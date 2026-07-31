"""engine 6 — CVE due-diligence (§5 종료 단계 · protocol F-3 기계화).

동적으로 확정했다고 그게 '신규'라는 뜻은 아니다. 공개 어드바이저리(NVD/Patchstack/
WPScan)는 **취약 함수명을 거의 적지 않기** 때문에 "이 버전 항목이 없다"는 것은 신규의
증거가 못 된다. R46 실패가 정확히 그것이었다: 미인증 확정건이 알고 보니
CVE-2023-46635 의 **닫히지 않은 절반**이었고, CWE 도 CVSS 벡터도 동일했는데 목록 조회만
하고 무관하다고 넘겼다.

이 모듈은 F-3 을 기계로 강제한다:
  1. 슬러그(+표시이름)로 NVD 가 아는 CVE 를 전부 끌어온다
  2. finding 과 대조해 **충돌 후보**를 점수화한다(같은 CWE / 같은 CVSS 벡터 / 같은 권한요건)
  3. 그 CVE 의 **취약 버전 소스를 내려받아** 문제의 함수를 직접 읽게 해준다
  4. 후보마다 **명시적 결론**(new / incomplete_fix / duplicate)을 KB 에 기록해야 통과

기계가 못 하는 것은 3번의 '읽고 판단'이다. 그래서 게이트가 강제하는 것은
"후보마다 결론을 적었는가"이지 "결론이 옳은가"가 아니다 — 정직하게 그 선을 긋는다.
"""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from . import config, kb, wporg

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE = config.WORKSPACE / ".cache" / "nvd"
UA = "rt-cve-check/0.1 (local security research)"
RATE_SLEEP = 6.0          # NVD 무인증 한도 5req/30s
VERDICTS = ("new", "probably_new", "incomplete_fix", "duplicate")

# 실사 깊이. KB 를 읽는 사람(협업자)이 신뢰도를 오해하지 않도록 반드시 같이 남긴다.
#   "source" — F-3 전체: 충돌 CVE 의 취약버전 소스를 받아 읽고(필요하면 패치 diff 까지) 판정.
#   "search" — 빠른 조회만: NVD 검색 + 충돌후보 대조까지. 소스는 안 읽었다.
DEPTHS = ("source", "search")

# 빠른 모드에서 '중복 의심'으로 올릴 최소 신호.
#   같은 CWE 는 그 자체로 강한 신호다 — R46 은 같은 CWE + 동일 벡터였는데도 놓쳤다.
STRONG_CONFLICT_REASON = "same CWE"

# our vuln_class -> the CWEs an advisory would carry for the same defect.
CLASS_CWE = {
    "sqli": {"CWE-89"},
    "xss": {"CWE-79", "CWE-80"},
    "ssrf": {"CWE-918"},
    "file_upload": {"CWE-434"},
    "path_traversal": {"CWE-22", "CWE-23", "CWE-36", "CWE-73"},
    "lfi": {"CWE-98", "CWE-22"},
    "deserialize": {"CWE-502"},
    "object_injection": {"CWE-502"},
    "rce": {"CWE-77", "CWE-78", "CWE-94", "CWE-95"},
    "broken_access_control": {"CWE-862", "CWE-863", "CWE-285", "CWE-266", "CWE-566"},
    "missing_authorization": {"CWE-862", "CWE-863", "CWE-285"},
    "idor": {"CWE-639", "CWE-862"},
    "auth_bypass": {"CWE-287", "CWE-288", "CWE-306", "CWE-640"},
    "privilege_escalation": {"CWE-269", "CWE-266", "CWE-268"},
    "csrf": {"CWE-352"},
    "open_redirect": {"CWE-601"},
    "info_disclosure": {"CWE-200", "CWE-538"},
    "header_injection": {"CWE-113", "CWE-93"},
}

_VEC_RE = re.compile(r"CVSS:3\.[01]/(?:[A-Z]{1,2}:[A-Z]/?)+")
_AFFECTED_RE = [
    re.compile(r"up to,? and including ([0-9][0-9.]*)", re.I),
    re.compile(r"through version ([0-9][0-9.]*)", re.I),
    re.compile(r"\bthrough ([0-9][0-9.]*)", re.I),
    re.compile(r"versions? before ([0-9][0-9.]*)", re.I),
    re.compile(r"\bbefore ([0-9][0-9.]*)", re.I),
    re.compile(r"<=\s*([0-9][0-9.]*)"),
]
_FIXED_RE = [
    re.compile(r"fixed in (?:version )?([0-9][0-9.]*)", re.I),
    re.compile(r"patched in (?:version )?([0-9][0-9.]*)", re.I),
]


# --------------------------------------------------------------------- NVD

@dataclass
class Cve:
    id: str
    cwes: list[str] = field(default_factory=list)
    vector: str = ""
    score: float | None = None
    published: str = ""
    description: str = ""

    @property
    def affected_upto(self) -> str:
        """마지막 취약 버전(=그 CVE 를 재현해야 할 버전) 추정."""
        for rx in _AFFECTED_RE:
            m = rx.search(self.description)
            if m:
                # "before X" 는 X 가 이미 고쳐진 버전이라는 뜻
                if rx.pattern.startswith(("versions? before", r"\bbefore")):
                    return ""
                return m.group(1).rstrip(".")   # 문장 끝 마침표가 딸려온다
        return ""

    @property
    def fixed_in(self) -> str:
        for rx in _FIXED_RE + [re.compile(r"versions? before ([0-9][0-9.]*)", re.I)]:
            m = rx.search(self.description)
            if m:
                return m.group(1).rstrip(".")
        return ""

    def to_dict(self) -> dict:
        return {"cve": self.id, "cwes": self.cwes, "vector": self.vector,
                "score": self.score, "published": self.published[:10]}


def _get(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60, context=ssl.create_default_context()) as r:
        return json.load(r)


def _english(cve: dict) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def _parse(v: dict) -> Cve:
    c = v["cve"]
    metrics = c.get("metrics", {})
    vector, score = "", None
    for key in ("cvssMetricV31", "cvssMetricV30"):
        if metrics.get(key):
            data = metrics[key][0].get("cvssData", {})
            vector = data.get("vectorString", "")
            score = data.get("baseScore")
            break
    return Cve(
        id=c.get("id", ""),
        cwes=[d["value"] for w in c.get("weaknesses", [])
              for d in w.get("description", []) if d.get("value", "").startswith("CWE-")],
        vector=vector, score=score,
        published=c.get("published", ""),
        description=_english(c),
    )


def _keyword(term: str) -> list[Cve]:
    q = urllib.parse.urlencode({"keywordSearch": term, "resultsPerPage": 200})
    return [_parse(v) for v in _get(f"{NVD}?{q}").get("vulnerabilities", [])]


def fetch_cves(slug: str, refresh: bool = False, verbose: bool = True) -> list[Cve]:
    """슬러그 + 표시이름 두 갈래로 NVD 를 조회하고 합친다(설명 기반 검색이라 둘 다 필요)."""
    CACHE.mkdir(parents=True, exist_ok=True)
    cached = CACHE / f"{slug}.json"
    if cached.exists() and not refresh:
        raw = json.loads(cached.read_text(encoding="utf-8"))
        return [Cve(**c) for c in raw.get("cves", [])]

    terms = [slug]
    try:
        name = wporg.get_plugin_info(slug).name
        if name and name.lower() != slug:
            terms.append(name)
    except Exception:  # noqa: BLE001 - name lookup is a nicety, slug search still runs
        pass

    seen: dict[str, Cve] = {}
    for i, t in enumerate(terms):
        if i:
            time.sleep(RATE_SLEEP)
        try:
            for c in _keyword(t):
                seen.setdefault(c.id, c)
        except Exception as e:  # noqa: BLE001
            if verbose:
                print(f"  [nvd] '{t}' query failed: {e}")
    out = sorted(seen.values(), key=lambda c: c.published, reverse=True)
    cached.write_text(json.dumps(
        {"slug": slug, "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
         "cves": [c.__dict__ for c in out]}, ensure_ascii=False, indent=1), encoding="utf-8")
    return out


# ------------------------------------------------------------- conflicts

def _finding_vector(entry: dict) -> str:
    blob = json.dumps(entry, ensure_ascii=False)
    m = _VEC_RE.search(blob)
    return m.group(0) if m else ""


def _finding_cwes(entry: dict) -> set[str]:
    cwe = entry.get("cwe")
    if cwe:
        vals = cwe if isinstance(cwe, list) else [cwe]
        got = {v if str(v).startswith("CWE-") else f"CWE-{v}" for v in vals}
        if got:
            return got
    return CLASS_CWE.get((entry.get("vuln_class") or "").lower(), set())


def _finding_access(entry: dict) -> str:
    blob = json.dumps(entry, ensure_ascii=False).lower()
    if "unauthenticated" in blob or "/pr:n/" in blob:
        return "unauth"
    for role in ("subscriber", "contributor", "author", "editor", "admin"):
        if role in blob:
            return role
    return ""


def conflicts(entry: dict, cves: list[Cve]) -> list[tuple[Cve, list[str]]]:
    """finding 과 '같은 결함일 수 있는' CVE 를 이유와 함께 돌려준다."""
    f_cwes = _finding_cwes(entry)
    f_vec = _finding_vector(entry)
    f_acc = _finding_access(entry)
    out = []
    for c in cves:
        why = []
        if f_cwes and set(c.cwes) & f_cwes:
            why.append(f"same CWE ({','.join(sorted(set(c.cwes) & f_cwes))})")
        if f_vec and c.vector and f_vec == c.vector:
            why.append("IDENTICAL CVSS vector")
        elif f_acc == "unauth" and "/PR:N/" in (c.vector or ""):
            why.append("both unauthenticated")
        if why:
            out.append((c, why))

    def rank(item):
        _c, w = item
        same_cwe = any(r.startswith("same CWE") for r in w)
        same_vec = "IDENTICAL CVSS vector" in w
        # 같은 CWE 가 가장 강한 신호, 그다음 벡터 동일. (R46: 둘 다 걸린 것이 진짜였다)
        return (not (same_cwe and same_vec), not same_cwe, not same_vec)

    out.sort(key=rank)
    return out


# ------------------------------------------------------- source retrieval

def fetch_version_source(slug: str, version: str) -> Path:
    """그 CVE 의 취약 버전을 받아 압축을 풀고 경로를 돌려준다(F-3 4단계용)."""
    dest = config.WORKSPACE / ".cache" / "versions"
    dest.mkdir(parents=True, exist_ok=True)
    return wporg.download_plugin_version(slug, version, base=dest)


def available_versions(slug: str) -> list[str]:
    def key(v: str):
        return [int(x) if x.isdigit() else 0 for x in v.split(".")]
    vs = [v for v in wporg.get_versions(slug) if v[:1].isdigit()]
    return sorted(vs, key=key)


# ------------------------------------------------------------- recording

def due_diligence(entry: dict) -> dict:
    return entry.get("cve_due_diligence") or {}


def is_resolved(entry: dict) -> bool:
    dd = due_diligence(entry)
    if dd.get("verdict") not in VERDICTS:
        return False
    if dd["verdict"] in ("incomplete_fix", "duplicate") and not dd.get("cve"):
        return False   # 중복/불완전패치라면 어느 CVE 인지 반드시 있어야 한다
    return bool(dd.get("evidence"))


def record(entry_id: str, verdict: str, evidence: str, cve: str = "",
           candidates: list[dict] | None = None, depth: str = "source",
           force: bool = False) -> str:
    """Write a CVE due-diligence conclusion onto a confirmed finding.

    Refuses to overwrite an existing conclusion unless force=True.  A plugin can
    have SEVERAL confirmed records, and picking the wrong id off a list silently
    replaced a collaborator's deeper evidence (2026-07-31: their conclusion came
    from fetching the pre-patch 1.16.13 and diffing it; the accidental overwrite
    had only read the current version).  Losing someone else's verification work
    is worse than a duplicate record, so this now fails loudly.
    """
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {VERDICTS}")
    if depth not in DEPTHS:
        raise ValueError(f"depth must be one of {DEPTHS}")
    if verdict in ("incomplete_fix", "duplicate") and not cve:
        raise ValueError("incomplete_fix / duplicate must name the CVE")
    if verdict == "new" and depth != "source":
        # 'new' 는 단정이다. 목록 조회만으로는 낼 수 없다 (R46 이 이렇게 틀렸다).
        raise ValueError(
            "verdict 'new' requires depth='source' — read the conflicting CVE's vulnerable "
            "version (and its patch diff) first. For a search-only check use 'probably_new'.")
    if not evidence.strip():
        raise ValueError("evidence is required: say what you actually checked")
    rec = kb._read_record(kb.FINDINGS_DIR, entry_id)
    if rec is None:
        return "not_found"
    # A provisional 'probably_new' is MEANT to be upgraded once someone reads the
    # old source, so that is not a clobber - it is the intended workflow.  What must
    # not vanish silently is a settled conclusion someone already did the deep work for.
    prior = rec.get("cve_due_diligence")
    if prior and prior.get("verdict") != "probably_new" and not force:
        raise ValueError(
            f"{entry_id} already has a settled CVE conclusion: "
            f"{prior.get('verdict')} {prior.get('cve', '')} (depth={prior.get('depth')}, "
            f"recorded {prior.get('checked_at')}).\n"
            f"  Evidence on file: {str(prior.get('evidence', ''))[:160]}...\n"
            "Refusing to overwrite. Check you passed the right finding id — a plugin can have "
            "several confirmed records. Pass force=True only if you intend to replace it.")
    rec["cve_due_diligence"] = {
        "checked_at": kb._now(),
        "sources": ["nvd"],
        "verdict": verdict,
        "depth": depth,
        "cve": cve,
        "evidence": evidence,
        "candidates": candidates or [],
    }
    if cve:
        rec["cve_relationship"] = f"{verdict.replace('_', '-')} {cve}"
    rec["updated_at"] = kb._now()
    rec.setdefault("history", []).append(
        {"at": kb._now(), "engine": "engine6-cve", "verdict": verdict, "evidence": evidence})
    kb._write_record(kb.FINDINGS_DIR, entry_id, rec)
    return "recorded"


def confirmed_for(slugs: list[str] | None = None) -> list[dict]:
    """실사 대상 = 우리가 확정한 건(가져온 CVE 레코드는 제외)."""
    out = []
    for e in kb.load_findings():
        if e.get("status") != "Confirmed" or e.get("source") == "cve-import":
            continue
        if slugs and e.get("target") not in slugs:
            continue
        out.append(e)
    return out


def unresolved(slugs: list[str] | None = None) -> list[dict]:
    return [e for e in confirmed_for(slugs) if not is_resolved(e)]


# ------------------------------------------------- quick (search-only) mode

def quick_check(entry: dict) -> dict:
    """검색만으로 '중복 거르기'를 한다. 소스는 읽지 않는다.

    돌려주는 dict:
      suggest  : 'duplicate_suspect' | 'probably_new'
      cves     : 그 플러그인에 대해 NVD 가 아는 CVE 전체
      conflicts: 같은 결함일 수 있는 후보(이유 포함)
      strong   : 같은 CWE 로 걸린 후보(=사람이 반드시 봐야 하는 것)
      evidence : KB 에 남길 요약 문장

    한계(반드시 그대로 보고할 것): NVD 가 0건이면 그건 '없다'가 아니라
    '이 검색으로는 안 걸린다'이다. 공개 어드바이저리는 취약 함수명을 거의 안 적으므로
    후보가 없다는 것도 신규의 증명이 되지 못한다. 그래서 결론은 'new' 가 아니라
    'probably_new' 이고, 제출 직전에 사람이 최종 확인해야 한다.
    """
    slug = entry.get("target", "")
    cves = fetch_cves(slug, entry.get("display_name") or "")
    conf = conflicts(entry, cves)
    strong = [(c, why) for c, why in conf
              if any(r.startswith(STRONG_CONFLICT_REASON) for r in why)]

    if strong:
        top, why = strong[0]
        suggest = "duplicate_suspect"
        evidence = (
            f"QUICK CHECK (search only, source NOT read). NVD knows {len(cves)} CVE(s) for "
            f"'{slug}'. Conflict candidate {top.id} matches on: {', '.join(why)}"
            f"{' — affects ' + top.affected_upto if top.affected_upto else ''}. "
            f"Treated as a possible duplicate; a human must compare before any submission.")
    else:
        suggest = "probably_new"
        near = f"; {len(conf)} weaker candidate(s): " + ", ".join(c.id for c, _ in conf[:4]) if conf else ""
        evidence = (
            f"QUICK CHECK (search only, source NOT read). NVD knows {len(cves)} CVE(s) for "
            f"'{slug}' and none matches this defect's CWE{near}. "
            f"NOTE: zero/no-match is a WEAK negative — public advisories rarely name the "
            f"vulnerable function, so this does not prove novelty. Verify before submitting.")

    return {
        "suggest": suggest,
        "cves": cves,
        "conflicts": conf,
        "strong": strong,
        "evidence": evidence,
    }


def quick_resolve(entry: dict) -> tuple[str, str]:
    """quick_check 결과를 KB 에 기록한다. 중복 의심이면 기록하지 않고 사람에게 넘긴다."""
    q = quick_check(entry)
    if q["suggest"] == "duplicate_suspect":
        return "needs_human", q["evidence"]
    cand = [{"cve": c.id, "why": why} for c, why in q["conflicts"][:5]]
    record(entry["id"], "probably_new", q["evidence"], candidates=cand, depth="search")
    return "probably_new", q["evidence"]
