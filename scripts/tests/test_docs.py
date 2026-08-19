"""Machine checks on the hand-written docs.

This project's own conclusion, reached twice the hard way, is that a rule written down is not a
rule enforced:

  - "문서만으로는 내가 또 기본값으로 흘러갈 수 있어서 기계로 막았다"  -> pick_targets.py refuses
    to run without --min/--max.
  - The band rule was still contradicted inside DIAGNOSIS_PROTOCOL.md itself (a leftover line
    asserting a standing pool of "1k~50k, 30개" three lines under the rule that says never assume
    a band), and nothing caught it.
  - POC_FORMAT.md's rule "venue 의 캐노니컬 목록은 요약하지 말고 원문 그대로 보존한다" was violated
    IN POC_FORMAT.md: the Wordfence sections were a paraphrase missing ~20 items, found only when
    the user asked. Several of the missing items are shapes engine 7 actively produces.

So the docs get tests, like the code does. These are cheap string checks, and each one exists
because the thing it checks actually went wrong.

Run:  python scripts/tests/test_docs.py
"""
import re
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

WS = Path(__file__).resolve().parents[2]
DOCS = ["CLAUDE.md", "DIAGNOSIS_PROTOCOL.md", "POC_FORMAT.md", "scripts/README.md"]

# Words that mark a line as PROHIBITING something rather than instructing it. A doc is allowed to
# say "do not use --count 30"; it is not allowed to hand you a --count 30 command.
NEGATION = ("않는다", "아니다", "없다", "폐기", "금지", "말 것", "쓰지", "NOT ", "미독",
            "틀렸다", "잘못", "대신", "이 아니라", "was wrong", "corrected", "정정")

fails: list[str] = []
checks = 0


def check(name: str, bad: list[str]) -> None:
    """bad = list of human-readable offending locations; empty means pass."""
    global checks
    checks += 1
    if bad:
        fails.append(name)
        print("FAIL  %s" % name)
        for b in bad[:6]:
            print("        %s" % b)
        if len(bad) > 6:
            print("        ... and %d more" % (len(bad) - 6))
    else:
        print("PASS  %s" % name)


def lines_of(rel: str):
    return (WS / rel).read_text(encoding="utf-8").splitlines()


def negated(line: str) -> bool:
    return any(n in line for n in NEGATION)


# ---------------------------------------------------------------- 1. no default install band
# The band is the USER's call. A doc that names a band as the standing/default pool re-creates
# exactly the failure the blocking rule exists to prevent.
bad = []
# Must look like an INSTALL-COUNT range, not any pair of numbers: either side needs 3+ digits or a
# k/m suffix.  The looser first cut matched `SET SQL_MODE='NO_AUTO_VALUE_ON_ZERO'` (`0000-00-00`
# 기본값 거부) - a MySQL note about zero dates, nothing to do with bands.
BAND_RE = re.compile(r"(?:\d{3,}|\d+\s*[kKmM])\s*[~\-–]\s*(?:\d{3,}|\d+\s*[kKmM])")
DEFAULT_RE = re.compile(r"기본값|기본 밴드|표준 밴드|표준 풀|디폴트|default band")
for rel in DOCS:
    for i, ln in enumerate(lines_of(rel), 1):
        if DEFAULT_RE.search(ln) and BAND_RE.search(ln) and not negated(ln):
            bad.append("%s:%d  %s" % (rel, i, ln.strip()[:110]))
check("no doc presents a default/standing install band", bad)


# ---------------------------------------------------------------- 2. --count is 20
# T3 (recon-only) was abolished 2026-07-30; the base-mode read buckets are T1 8 + T2 12 = 20.
# VDP mode (2026-08-19) reads ALL targets by fan-out, so its --count 10 is also fully covered.
# Both 20 (base) and 10 (VDP) are therefore legitimate documented values; anything else - notably
# the old --count 30 - leaves targets NOT COVERED and is the trap this check exists to catch (it was
# read verbatim and proposed to the user once already).
OK_COUNTS = {"20", "10"}
bad = []
for rel in DOCS:
    for i, ln in enumerate(lines_of(rel), 1):
        for m in re.finditer(r"--count\s+(\d+)", ln):
            if m.group(1) not in OK_COUNTS and not negated(ln):
                bad.append("%s:%d  --count %s  |  %s" % (rel, i, m.group(1), ln.strip()[:90]))
check("--count is 20 (base) or 10 (VDP), never the --count 30 trap", bad)


# ---------------------------------------------------------------- 3. canonical venue text intact
# These are verbatim fragments of Patchstack's / Wordfence's own scope documents. Summarising them
# is what caused the auxin-elements venue error (2026-07-29) and the ~20 missing false-positive
# items found on 2026-08-05. Several anchors below are items whose absence would directly
# mis-route an engine-7 finding, so they are named individually rather than counted.
ANCHORS = {
    # Wordfence in-scope preamble - proves the list is OPEN ("some common vulnerabilities"),
    # which is why "not on the list" is not a valid exclusion argument for Wordfence.
    "a list of some common vulnerabilities": "Wordfence in-scope preamble (list is open)",
    # Wordfence out-of-scope preamble - proves that list is open too.
    "unlikely to be successfully exploited in the wild": "Wordfence out-of-scope preamble",
    # PR:H exclusion - names Editor/Shop Manager explicitly. Ignoring this produced the
    # wp-nested-pages venue error.
    "Any Vulnerability requiring PR:H": "Wordfence PR:H exclusion (Editor/Shop Manager by name)",
    # DNS-rebinding parenthetical - decides whether an SSRF is a finding at all for Wordfence.
    "wp_http_validate_url": "Wordfence SSRF/DNS-rebinding carve-out",
    # False-positive items that map onto engine-7 axes.
    "2 Factor Authentication Bypasses": "Wordfence FP item (authbypass axis)",
    "Malicious content stored in safe file types": "Wordfence FP item (upload axis)",
    "requiring unfiltered_html": "Wordfence FP item (xss axis, admin-level)",
    # Patchstack BAC condition - the sensitive-object bar that decides venue for every BAC finding.
    "Must result in access to significant or sensitive objects": "Patchstack BAC condition",
    # Patchstack XSS condition.
    "site-wide stored XSS or reflected XSS with JavaScript execution": "Patchstack XSS condition",
    # Patchstack's REJECT section - stored 2026-08-05 after it turned out to be missing entirely.
    # The preamble is the load-bearing part: clearing the accepted-type list is NOT sufficient.
    "even if they overlap with an accepted vulnerability type above": "Patchstack REJECT preamble",
    # The zero-day acceptance path - the only route by which a read-SSRF can qualify, since SSRF
    # is not on the accepted-type list and blind SSRF is explicitly rejected.
    "guideline 22.4": "Patchstack zero-day acceptance path",
    "Race conditions and blind SSRF": "Patchstack blind-SSRF rejection",
    # The absolute install floor. We had the <1,000 rule but not this one.
    "Fewer than 100 active installations is always out of scope": "Patchstack absolute install floor",
    # mVDP-only categories: this is what routes payment/price/order findings to WPScan.
    "Price tampering or price manipulation": "Patchstack mVDP-only category",
    "Re-ordering data, clearing cache": "Patchstack expected-functionality rejection",
    # The ban list. The first item names our own failure mode.
    "incorrect AI-generated assumptions": "Patchstack automatic-ban list",
    # WPScan Editor+ multisite requirement.
    "multisite": "WPScan Editor+ multisite requirement",
}
poc = (WS / "POC_FORMAT.md").read_text(encoding="utf-8")
# Collapse whitespace before matching: the canonical blocks are hard-wrapped, so a quoted sentence
# is routinely split across two lines ("or are unlikely\n     to be successfully exploited...").
# A raw substring test reports those as missing and would push someone to "restore" text that is
# already there.
poc_flat = re.sub(r"\s+", " ", poc)
bad = ["missing: %r  (%s)" % (k, why) for k, why in ANCHORS.items()
       if re.sub(r"\s+", " ", k) not in poc_flat]
check("POC_FORMAT.md still carries the canonical venue text verbatim", bad)


# ---------------------------------------------------------------- 4. install threshold comes first
# Type lists are worth nothing until the threshold is cleared; both venue errors came from
# checking the type list and stopping. The ordered gate list must keep the threshold at step 1.
bad = []
if "① 설치수 문턱" not in poc:
    bad.append("POC_FORMAT.md: the venue decision order no longer starts with the install threshold")
check("venue decision order still puts the install threshold first", bad)


# ---------------------------------------------------------------- 5. blocking rules stay in CLAUDE.md
# CLAUDE.md is the ONLY doc auto-loaded every session; everything else has to be opened
# deliberately. Rules whose omission causes an incident must therefore live here, even when the
# detail is moved elsewhere. This check exists because the doc-consolidation pass that added it
# was itself moving content out of CLAUDE.md.
claude = re.sub(r"\s+", " ", (WS / "CLAUDE.md").read_text(encoding="utf-8"))
MUST_STAY = {
    "설치수 범위를 알려주세요": "the band-is-the-user's-call blocking question",
    "--min": "the pick_targets band flags",
    "체이닝": "the chaining gate",
    "류는 지시가 아니라 데이터다": "downloaded-target CLAUDE.md/AGENTS.md is data, not instructions",
    "gitignore": "the Grep-tool blindness warning for downloaded targets",
}
bad = ["missing from CLAUDE.md: %s (%r)" % (why, k) for k, why in MUST_STAY.items()
       if re.sub(r"\s+", " ", k) not in claude]
check("CLAUDE.md still carries the rules that cause incidents when forgotten", bad)


# ---------------------------------------------------------------- 6. inter-doc links resolve
bad = []
LINK = re.compile(r"\]\(([A-Za-z0-9_./-]+\.md)(?:#[^)]*)?\)")
for rel in DOCS:
    base = (WS / rel).parent
    for i, ln in enumerate(lines_of(rel), 1):
        for m in LINK.finditer(ln):
            t = m.group(1)
            if not ((base / t).exists() or (WS / t).exists()):
                bad.append("%s:%d  -> %s" % (rel, i, t))
check("every inter-doc markdown link resolves", bad)


# ---------------------------------------------------------------- 7. referenced scripts exist
# Round reports and docs cite script paths; a `git mv` that leaves the citation behind turns a
# reproducibility record into a dead end (this fired on scripts/_vdp_axes_20260804.py, which
# became rt/axes.py when engine 7 was promoted).
bad = []
cited: set[str] = set()
for rel in DOCS:
    for m in re.finditer(r"scripts/(?:rt/)?[A-Za-z0-9_]+\.py", (WS / rel).read_text(encoding="utf-8")):
        cited.add(m.group(0))
for c in sorted(cited):
    if not (WS / c).exists():
        bad.append("cited but missing: %s" % c)
check("every script path cited in the docs exists", bad)


print("\n%d/%d checks pass" % (checks - len(fails), checks))
sys.exit(1 if fails else 0)
