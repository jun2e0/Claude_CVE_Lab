#!/usr/bin/env python
"""engine 6 CLI — 확정건의 CVE 실사(due diligence). protocol §5 종료 단계 / F-3.

"목록에 그 버전 항목이 없다"는 신규의 증거가 아니다(공개 어드바이저리는 함수명을 안 적는다).
이 도구는 후보를 뽑아 주고, 결론을 KB 에 강제로 남기게 한다. 실제 판단(옛 버전 소스를
읽는 일)은 사람이 한다.

전형적 흐름:
  # 1) 확정건 전수 상태 보기 (게이트가 무엇을 막고 있는지)
  python scripts/cve_check.py --audit

  # 2) 한 건에 대해 충돌 후보 뽑기
  python scripts/cve_check.py --finding <id>

  # 3) 충돌 CVE 의 취약 버전 소스를 받아서 그 함수를 직접 읽는다
  python scripts/cve_check.py --fetch <slug> <version>

  # 4) 읽은 결과를 결론으로 기록 (이게 있어야 게이트 통과)
  python scripts/cve_check.py --resolve <id> --verdict new \
      --evidence "4.1.1 을 받아 class-message-page.php 를 확인: delete_message 는 4.1.1/4.1.2/5.0 동일, 공개 CSRF 패치는 class-settings-menu.php 만 수정"
  python scripts/cve_check.py --resolve <id> --verdict incomplete_fix --cve CVE-2023-46635 \
      --evidence "4.2.0 에선 네 핸들러 모두 게이트 없음; 4.2.1 이 sortable_* 에 공개 프론트 nonce 를 붙여 미인증 경로가 남음"
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
except Exception:
    pass

from rt import cvecheck, kb  # noqa: E402


def _short(entry: dict) -> str:
    return (f"{entry.get('target')} {entry.get('version')} · {entry.get('vuln_class')} · "
            f"{entry.get('file')}:{entry.get('line')}")


def cmd_audit(slugs: list[str] | None) -> int:
    rows = cvecheck.confirmed_for(slugs)
    if not rows:
        print("확정건 없음.")
        return 0
    done = [e for e in rows if cvecheck.is_resolved(e)]
    todo = [e for e in rows if not cvecheck.is_resolved(e)]

    print("=" * 100)
    print(f"CVE DUE-DILIGENCE AUDIT — 확정 {len(rows)}건 / 기록됨 {len(done)} / 미기록 {len(todo)}")
    print("=" * 100)
    if done:
        print("\n### 기록 완료 ###")
        for e in sorted(done, key=lambda x: x.get("target", "")):
            dd = cvecheck.due_diligence(e)
            tag = dd["verdict"] + (f" [{dd['cve']}]" if dd.get("cve") else "")
            print(f"  [{tag:28}] {e['id']}  {_short(e)}")
    if todo:
        print("\n### 미기록 (게이트 차단 대상) ###")
        for e in sorted(todo, key=lambda x: x.get("target", "")):
            print(f"  {e['id']}  {_short(e)}")
        print(f"\n>>> {len(todo)}건. 각각 --finding <id> 로 후보를 보고 --resolve 로 결론을 남길 것.")
    return 0 if not todo else 1


def cmd_finding(entry_id: str, refresh: bool) -> int:
    entry = next((e for e in kb.load_findings() if e.get("id") == entry_id), None)
    if entry is None:
        print(f"finding {entry_id} 없음")
        return 1
    slug = entry.get("target", "")
    print(f"# {_short(entry)}")
    print(f"#   CWE(추정): {sorted(cvecheck._finding_cwes(entry)) or '-'}   "
          f"vector: {cvecheck._finding_vector(entry) or '-'}   "
          f"access: {cvecheck._finding_access(entry) or '-'}\n")

    cves = cvecheck.fetch_cves(slug, refresh=refresh)
    print(f"NVD 가 아는 {slug} 관련 CVE: {len(cves)}건")
    hits = cvecheck.conflicts(entry, cves)
    if not hits:
        print("\n충돌 후보 없음 → 'new' 로 기록해도 되지만, 근거(무엇을 확인했는지)는 반드시 적을 것.")
        return 0

    print(f"\n### 충돌 후보 {len(hits)}건 — 각각 취약버전 소스를 읽고 결론을 내야 한다 ###")
    for c, why in hits:
        print(f"\n  {c.id}  ({c.published[:10]}, CVSS {c.score} {c.vector})")
        print(f"    사유 : {'; '.join(why)}")
        print(f"    CWE  : {', '.join(c.cwes) or '-'}")
        upto, fixed = c.affected_upto, c.fixed_in
        print(f"    취약 : ~{upto or '?'}   고쳐진버전: {fixed or '?'}")
        print(f"    설명 : {c.description[:160]}")
        if upto:
            print(f"    다음 : python scripts/cve_check.py --fetch {slug} {upto}")
        elif fixed:
            print(f"    다음 : 고쳐진 버전 {fixed} 직전 버전을 받아 확인 "
                  f"(사용가능 버전: python scripts/cve_check.py --versions {slug})")
    print("\n>>> 읽은 뒤 --resolve 로 결론(new / incomplete_fix / duplicate)을 기록해야 게이트가 열린다.")
    return 0


def cmd_fetch(slug: str, version: str) -> int:
    try:
        path = cvecheck.fetch_version_source(slug, version)
    except Exception as e:  # noqa: BLE001
        print(f"[fail] {slug} {version}: {e}")
        print("       (배포에서 내려간 버전일 수 있다 → 취약버전 vs 현재버전 비교로 대체)")
        print(f"       사용가능 버전: python scripts/cve_check.py --versions {slug}")
        return 1
    print(f"[ok] {path}")
    print("     이제 그 CVE 가 지목했을 함수를 직접 읽고, 지금 버전과 비교하라.")
    return 0


def cmd_versions(slug: str) -> int:
    vs = cvecheck.available_versions(slug)
    print(f"{slug}: 받을 수 있는 버전 {len(vs)}개")
    print("  " + ", ".join(vs))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--audit", action="store_true", help="확정건 전수 실사 상태")
    ap.add_argument("--slugs", help="--audit 범위를 쉼표구분 슬러그로 제한")
    ap.add_argument("--finding", metavar="ID", help="이 확정건의 충돌 CVE 후보를 뽑는다")
    ap.add_argument("--fetch", nargs=2, metavar=("SLUG", "VERSION"),
                    help="그 CVE 의 취약 버전 소스를 내려받는다")
    ap.add_argument("--versions", metavar="SLUG", help="받을 수 있는 버전 목록")
    ap.add_argument("--refresh", action="store_true", help="NVD 캐시 무시하고 다시 조회")
    ap.add_argument("--resolve", metavar="ID", help="결론 기록")
    ap.add_argument("--verdict", choices=cvecheck.VERDICTS)
    ap.add_argument("--cve", default="", help="incomplete_fix / duplicate 일 때 필수")
    ap.add_argument("--evidence", default="", help="어느 버전의 무엇을 읽었는지 (필수)")
    args = ap.parse_args()

    if args.versions:
        return cmd_versions(args.versions)
    if args.fetch:
        return cmd_fetch(args.fetch[0], args.fetch[1])
    if args.finding:
        return cmd_finding(args.finding, args.refresh)
    if args.resolve:
        if not args.verdict:
            ap.error("--resolve 는 --verdict 가 필요하다")
        try:
            r = cvecheck.record(args.resolve, args.verdict, args.evidence, args.cve)
        except ValueError as e:
            ap.error(str(e))
        print(f"[{r}] {args.resolve} -> {args.verdict}" + (f" ({args.cve})" if args.cve else ""))
        return 0 if r == "recorded" else 1
    slugs = [s.strip() for s in args.slugs.split(",")] if args.slugs else None
    return cmd_audit(slugs)


if __name__ == "__main__":
    raise SystemExit(main())
