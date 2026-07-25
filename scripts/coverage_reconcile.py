#!/usr/bin/env python3
"""coverage_reconcile.py — 라운드 종료 게이트 (커버리지 강제).

문제(회고): 진단 라운드에서 파이프라인이 뽑은 후보를 Claude가 기억으로만 추적하다
일부를 안 읽고 넘겨도 아무도 못 잡았다(예: psn-pagespeed-ninja dataflow 4건).
DIAGNOSIS_PROTOCOL의 "후보 뽑히면 정독" 규칙이 문서 산문이라 강제력이 없었다.

이 스크립트는 그걸 기계로 강제한다:
  - 라운드의 각 플러그인마다 파이프라인이 남긴 KB 레코드를 읽어
  - 각 후보의 "닫힘 상태"를 대조: manual-FP(failed/로 이동) / Confirmed / dynamic 처리됨 = 읽음
  - findings/에 status=Candidate로 남았는데 수동 리뷰 흔적(engine=manual/engine1-manual/
    dynamic ...)이 없는 것 = UNREAD (규칙 위반)
  - UNREAD>0 이면 exit 1 → "라운드 완료"라고 말할 수 없게 하는 게이트

또한 mark_manual_fp가 실제 후보 shard에 안 붙은 경우(파일:라인 오키)도 여기서 드러난다:
그런 후보는 findings/에 Candidate로 그대로 남아 UNREAD로 뜬다. 정확한 파일:라인을
출력하므로 그 키로 다시 mark_manual_fp 하면 닫힌다.

사용:
  python scripts/coverage_reconcile.py --slugs-file scripts/_round13_slugs.txt
  python scripts/coverage_reconcile.py --slugs dokan-lite,mainwp,...
  # 게이트로: 종료코드 1 이면 아직 안 닫힌 후보가 있다는 뜻.
"""
import sys
import argparse
import re

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))

from rt import kb, config, cvecheck  # noqa: E402

# 후보가 "수동으로 처리됐다"고 인정하는 history 엔진들.
MANUAL_ENGINES = {
    "manual", "engine1-manual", "engine1b-manual",
    "dynamic", "engine3-dynamic", "engine3-dynamic+reachability",
    "engine1-manual+reachability",
}


def _has_manual_touch(entry: dict) -> bool:
    """이 레코드에 수동 리뷰/동적확정 흔적이 있나."""
    if entry.get("manual_review"):
        return True
    if entry.get("dynamic") or entry.get("dynamic_verdict"):
        return True
    if entry.get("source") == "manual-diagnosis":
        return True
    for h in entry.get("history", []):
        if h.get("engine") in MANUAL_ENGINES:
            return True
    return False


def _is_authz_or_dataflow_single(entry: dict) -> bool:
    """auto-FP 중 protocol이 'T3에서도 스팟체크하라'는 부류(authz/dataflow 단독)인가."""
    v = (entry.get("verdict") or "").lower()
    cls = (entry.get("vuln_class") or "").lower()
    engines = [e.lower() for e in (entry.get("engines") or [])]
    return (
        "dataflow" in v
        or "authgated" in v
        or "broken_access" in cls
        or "authz" in " ".join(engines)
        or "custom-df" in engines
    )


def _cve_gate(slugs: list[str]) -> list[dict]:
    """확정건은 CVE 실사 결론이 기록돼 있어야 한다 (protocol F-3 / engine6).

    '동적으로 터졌다'와 '신규다'는 다른 주장이다. 공개 어드바이저리는 함수명을 안 적으므로
    목록 조회만으로 신규를 결론낼 수 없다(R46: 확정건 하나가 CVE-2023-46635 의 불완전
    패치였다). 결론(new/incomplete_fix/duplicate)을 KB 에 남기지 않으면 라운드를 못 닫는다.
    """
    return cvecheck.unresolved(slugs)


def reconcile(slugs: list[str]) -> int:
    total_open = total_unread = total_confirmed = total_manual_fp = 0
    total_spotcheck = 0
    rows = []
    unread_detail = []

    for slug in slugs:
        prior = kb.prior_for_plugin(slug)  # findings/ + failed/ for this target
        findings = [e for e in prior if e.get("status") != "FalsePositive"]
        failed = [e for e in prior if e.get("status") == "FalsePositive"]

        open_cands = [e for e in findings if e.get("status") == "Candidate"]
        confirmed = [e for e in findings if e.get("status") == "Confirmed"]
        manual_fp = [e for e in failed if _has_manual_touch(e)]
        auto_fp = [e for e in failed if not _has_manual_touch(e)]

        # 열린 후보 중 수동 흔적 없는 것 = UNREAD
        unread = [e for e in open_cands if not _has_manual_touch(e)]
        read_kept = [e for e in open_cands if _has_manual_touch(e)]

        # auto-FP 중 authz/dataflow 단독(스팟체크 권고 대상)
        spotcheck = [e for e in auto_fp if _is_authz_or_dataflow_single(e)]

        total_open += len(open_cands)
        total_unread += len(unread)
        total_confirmed += len(confirmed)
        total_manual_fp += len(manual_fp)
        total_spotcheck += len(spotcheck)

        # 파이프라인이 이 플러그인을 스캔은 했나 (레코드 0이면 표면 0 = 후보 없음)
        n_actionable = len(open_cands) + len(confirmed) + len(manual_fp)
        status = "OK" if not unread else f"!! {len(unread)} UNREAD"
        rows.append((slug, n_actionable, len(confirmed), len(manual_fp),
                     len(read_kept), len(unread), len(spotcheck), status))

        for e in unread:
            unread_detail.append(
                f"  {slug}  {e.get('file')}:{e.get('line')}  "
                f"[{e.get('vuln_class')}/{e.get('verdict')}]  id={e.get('id')}")

    # ---- 출력 ----
    print("=" * 100)
    print("COVERAGE RECONCILE — 라운드 후보 대조 (findings/ Candidate 미해결 = UNREAD)")
    print("=" * 100)
    hdr = f"{'plugin':40} {'cand':>5} {'conf':>5} {'mFP':>5} {'keptR':>6} {'UNREAD':>7} {'spot?':>6}  status"
    print(hdr)
    print("-" * 100)
    for slug, nc, conf, mfp, kept, unr, spot, status in sorted(rows, key=lambda r: (-r[5], -r[1])):
        print(f"{slug:40} {nc:>5} {conf:>5} {mfp:>5} {kept:>6} {unr:>7} {spot:>6}  {status}")
    print("-" * 100)
    print(f"{'TOTAL':40} {total_open + total_confirmed + total_manual_fp:>5} "
          f"{total_confirmed:>5} {total_manual_fp:>5} {'':>6} {total_unread:>7} {total_spotcheck:>6}")

    if unread_detail:
        print("\n### UNREAD 후보 (반드시 정독 후 kb.mark_manual_fp/confirm 으로 닫을 것) ###")
        print("\n".join(unread_detail))
        print(f"\n>>> 아직 {total_unread}건 미해결. 정확한 file:line 으로 mark_manual_fp 하면 닫힌다.")

    if total_spotcheck:
        print(f"\n(참고) auto-FP 중 authz/dataflow 단독 {total_spotcheck}건은 protocol상 "
              f"T3에서도 스팟체크 권고 대상 — 필요시 --show-spotcheck 로 나열)")

    # ---- CVE 실사 게이트 (확정건 전용) ----
    cve_todo = _cve_gate(slugs)
    if cve_todo:
        print(f"\n### CVE 실사 미기록 {len(cve_todo)}건 — 확정건은 결론 없이 라운드를 닫을 수 없다 ###")
        for e in cve_todo:
            print(f"  {e.get('id')}  {e.get('target')} {e.get('version')}  "
                  f"{e.get('file')}:{e.get('line')}  [{e.get('vuln_class')}]")
        print("  >>> python scripts/cve_check.py --finding <id>   (충돌 후보 확인)")
        print("  >>> python scripts/cve_check.py --resolve <id> --verdict new|incomplete_fix|duplicate "
              "[--cve CVE-...] --evidence \"어느 버전의 무엇을 읽었는지\"")
    elif total_confirmed:
        print(f"\n(CVE 실사) 확정 {total_confirmed}건 전부 결론 기록됨.")

    ok = total_unread == 0 and not cve_todo
    parts = []
    parts.append("UNREAD=0" if total_unread == 0 else f"UNREAD={total_unread}")
    parts.append("CVE-DD=0" if not cve_todo else f"CVE-DD-MISSING={len(cve_todo)}")
    print("\nGATE:", ("PASS (" if ok else "FAIL (") + ", ".join(parts) + ")")
    return 0 if ok else 1


def show_spotcheck(slugs: list[str]) -> None:
    print("\n### auto-FP 중 authz/dataflow 단독 (T3 스팟체크 권고) ###")
    for slug in slugs:
        for e in kb.prior_for_plugin(slug):
            if e.get("status") == "FalsePositive" and not _has_manual_touch(e) and _is_authz_or_dataflow_single(e):
                print(f"  {slug}  {e.get('file')}:{e.get('line')}  [{e.get('vuln_class')}/{e.get('verdict')}]")


def _load_slugs(args) -> list[str]:
    if args.slugs:
        return [s.strip() for s in args.slugs.split(",") if s.strip()]
    if args.slugs_file:
        txt = (config.WORKSPACE / args.slugs_file if not __import__("os").path.isabs(args.slugs_file)
               else __import__("pathlib").Path(args.slugs_file)).read_text(encoding="utf-8")
        return [re.sub(r"\s+", "", s) for s in txt.splitlines() if s.strip()]
    raise SystemExit("need --slugs or --slugs-file")


def main():
    ap = argparse.ArgumentParser(description="라운드 커버리지 대조 게이트")
    ap.add_argument("--slugs-file", help="한 줄에 슬러그 하나 (예: scripts/_round13_slugs.txt)")
    ap.add_argument("--slugs", help="쉼표구분 슬러그 목록")
    ap.add_argument("--show-spotcheck", action="store_true", help="authz/dataflow auto-FP 나열")
    args = ap.parse_args()
    slugs = _load_slugs(args)
    rc = reconcile(slugs)
    if args.show_spotcheck:
        show_spotcheck(slugs)
    sys.exit(rc)


if __name__ == "__main__":
    main()
