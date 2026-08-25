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

# ── 체이닝 게이트 (사용자 지시 2026-07-28: "항상 체이닝을 통해 더 심각한 취약점으로
#    이어질 수 있는지 확인해 달라") ────────────────────────────────────────────────
#
# 왜 게이트인가: 나는 이 라운드에서 확정 3건에 대해 건별 에스컬레이션은 했지만
# 프로토콜 §I-2(프리미티브를 read 지점으로 추적)를 최고가치 건(paytpv)에 적용하지 않았다.
# 사용자가 물어서야 돌렸고, 돌리니 A:N→A:L 로 점수가 바뀌고 "주문 1건"이 "전 고객"이 됐다.
# 즉 체이닝은 **하면 좋은 것이 아니라 안 하면 임팩트를 틀리게 적는 것**이다.
# 산문 규칙은 세션이 바뀌면 사라지므로 CVE 실사와 똑같이 기계로 강제한다.
#
# 기계가 강제하는 건 "체이닝을 시도하고 결론을 적었는가"이지 "결론이 옳은가"가 아니다.
# **"안 올랐다"도 유효한 결론이다** — 무엇을 시도해서 왜 안 됐는지만 적혀 있으면 통과다.
# ⚠ 컷오버는 "이미 끝난 라운드는 건드리지 않는다"는 뜻이다 (사용자 지시 2026-07-28).
#   처음엔 "2026-07-28"(날짜)로 잡았는데, 그러면 같은 날 이미 닫힌 협업자 라운드까지 걸린다.
#   그 라운드는 커밋·푸시가 끝난 상태라 깨지는 건 없지만, 게이트를 다시 돌리면 빨간불이 뜬다.
#   규칙을 소급해서 남의 완료된 작업을 빨간불로 만들면 게이트를 무시하게 되고, 그 순간 게이트는 죽는다.
#   ⇒ 이 시각 **이후에 확정되는 건부터** 적용한다. 지금까지의 확정건은 전부 면제(집계만 출력).
CHAIN_GATE_SINCE = "2026-07-28T13:00:00"
CHAIN_METHOD_HINTS = ("escalation", "chain")


def _confirmed_at(entry: dict) -> str:
    """이 레코드가 '확정'된 시점. history 의 confirmed 항목 우선, 없으면 updated_at.

    반환값은 'YYYY-MM-DDTHH:MM:SS' 19자로 잘라 비교에 쓴다 — KB 에 'Z' 로 끝나는 것과
    '+00:00' 으로 끝나는 것이 섞여 있어서 문자열 비교가 접미사 때문에 어긋날 수 있다.
    (둘 다 UTC 라 앞 19자만 보면 안전하다.)
    """
    for h in entry.get("history", []):
        if (h.get("verdict") or "").lower() == "confirmed" and h.get("at"):
            return str(h["at"])[:19]
    return str(entry.get("updated_at") or "")[:19]


def _has_chain_record(entry: dict) -> bool:
    """체이닝/에스컬레이션을 시도하고 결론을 남겼나."""
    dyn = entry.get("dynamic") or {}
    if str(dyn.get("escalation_attempted") or "").strip():
        return True
    for v in entry.get("verification", []):
        if not isinstance(v, dict):
            # verification entries are normally dicts ({"method": ...}); a manual record may
            # store plain strings. Don't crash the whole round gate on the shape - skip them
            # (the escalation_attempted field above is the reliable chain signal for such records).
            continue
        m = (v.get("method") or "").lower()
        if any(h in m for h in CHAIN_METHOD_HINTS):
            return True
    return False


def _chain_gate(confirmed: list[dict]) -> tuple[list[dict], int]:
    """(막아야 할 확정건, 컷오버 이전이라 면제된 건수).

    이미 reconcile() 이 로드해 둔 확정건 리스트를 받는다 — KB 를 두 번 스캔하면
    라운드마다 수십 초가 더 든다(샤드 1.3만 개).
    """
    todo, grandfathered = [], 0
    for e in confirmed:
        if _has_chain_record(e):
            continue
        if _confirmed_at(e) < CHAIN_GATE_SINCE:
            grandfathered += 1
            continue
        todo.append(e)
    return todo, grandfathered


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
    axis_seen: dict[str, list[int]] = {}   # axis -> [raised, closed] across the round
    rows = []
    unread_detail = []
    dup_detail = []             # 확정건과 같은 줄에 있는 다른 레코드 (kb.promote() 미사용 신호)
    swept: list = []            # engine 8 스윕 기록이 있는 대상
    not_swept: list = []        # 스윕 기록이 없는 대상 (= 봤다는 증거 없음)
    all_confirmed = []          # 체이닝 게이트가 재사용한다 (KB 재스캔 방지)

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

        # engine 7 coverage, counted rather than narrated. "이 클래스를 봤다" used to be a sentence
        # a human wrote into the round report; now it is arithmetic the gate prints, so a class
        # that was never exercised shows up as an absent row instead of an unwritten claim.
        for e in findings + failed:
            rid = str(e.get("rule_id") or "")
            if not rid.startswith("axes/"):
                continue
            slot = axis_seen.setdefault(rid.split("/", 1)[1], [0, 0])
            slot[0] += 1
            if e.get("status") != "Candidate" or _has_manual_touch(e):
                slot[1] += 1

        # engine 8: 이 대상이 실제로 진입점 스윕을 받았는가.
        # 이전에는 후보 0 인 대상이 자동으로 OK 였다 — `unread` 가 '열린 후보'에서 파생되는데
        # 후보가 0이면 열린 것도 0이라 조건이 저절로 참이 된다. 2026-08-04b 라운드에서 20개 중
        # 10개가 그렇게 통과했다. 이제 "훑었고 아무것도 없었다"와 "안 훑었다"를 구분한다.
        sw = kb.load_sweep(slug)
        if sw:
            swept.append((slug, sw))
        else:
            not_swept.append(slug)

        # 확정건과 같은 file:line 에 다른 id 의 레코드가 또 있으면 알린다 (경고이지 FAIL 아님).
        # kb.record() 로 확정을 손으로 새로 쓰면 이 모양이 나온다 — 지문에 sink 문자열이 들어가서
        # 엔진이 본 것("direct SQL write")과 사람이 쓴 것("$wpdb->query (TRUNCATE)")이 다른 id 가
        # 되기 때문이다. 2026-08-04b 에 그 중복을 닫다가 확정건까지 날렸다. 정답은 kb.promote().
        for c in confirmed:
            twins = [e for e in prior
                     if e.get("id") != c.get("id") and e.get("file") == c.get("file")
                     and int(e.get("line", -1)) == int(c.get("line", -2))]
            for t in twins:
                dup_detail.append((slug, c.get("id"), t.get("id"), t.get("status"),
                                   c.get("file"), c.get("line"),
                                   c.get("vuln_class"), t.get("vuln_class")))

        all_confirmed.extend(confirmed)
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

    if axis_seen:
        print()
        print("(engine 7 축) 축이 올린 후보 / 그중 닫힌 것")
        for name in sorted(axis_seen):
            raised, closed = axis_seen[name]
            mark = "OK" if raised == closed else f"!! {raised - closed} 미해결"
            print(f"    {name:<12} {closed:>3}/{raised:<3}  {mark}")
    else:
        print()
        print("(engine 7 축) 이 라운드에서 축이 올린 후보 없음 — 축이 실제로 돌았는지 "
              "bulk 로그의 'engine7(axes)=' 줄로 확인할 것 (0건과 미실행은 다르다).")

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

    # ---- 체이닝 게이트 (확정건 전용) ----
    chain_todo, grandfathered = _chain_gate(all_confirmed)
    if chain_todo:
        print(f"\n### 체이닝 패스 미기록 {len(chain_todo)}건 — 확정건은 "
              f"'이 프리미티브로 뭘 더 할 수 있나'를 시도하고 결론을 남겨야 닫힌다 ###")
        for e in chain_todo:
            print(f"  {e.get('id')}  {e.get('target')} {e.get('version')}  "
                  f"{e.get('file')}:{e.get('line')}  [{e.get('vuln_class')}]")
        print("  >>> 프로토콜 §I-1 다섯 단계 + §I-2b(순차 ID면 N명 심고 전수 워크)")
        print("  >>> 결론을 KB 에 남긴다: dynamic.escalation_attempted, 또는")
        print("      verification[].method 에 'escalation'/'chain' 을 포함한 항목")
        print("  >>> \"안 올랐다\"도 유효한 결론이다 — 무엇을 시도해서 왜 안 됐는지 적으면 통과한다")
    elif total_confirmed:
        # ⚠ 면제된 건을 "기록됨"으로 세면 안 된다 — 없는 근거를 있다고 말하는 셈이다.
        recorded = total_confirmed - grandfathered
        if grandfathered and recorded:
            print(f"(체이닝) 확정 {total_confirmed}건 = 시도·결론 기록 {recorded}건 "
                  f"+ 컷오버({CHAIN_GATE_SINCE}) 이전이라 면제 {grandfathered}건.")
        elif grandfathered:
            print(f"(체이닝) 확정 {total_confirmed}건 전부 컷오버({CHAIN_GATE_SINCE}) 이전 — "
                  f"**면제이지 기록이 아니다.** 이 라운드엔 체이닝 결론이 없다.")
        else:
            print(f"(체이닝) 확정 {total_confirmed}건 전부 시도·결론 기록됨.")
    elif grandfathered:
        print(f"(체이닝) 컷오버({CHAIN_GATE_SINCE}) 이전 확정 {grandfathered}건 면제.")

    # ---- engine 8: 진입점 스윕 커버리지 (라운드 요약 필수 항목을 게이트가 생성한다) ----
    n_all = len(swept) + len(not_swept)
    ep = sum(s.get("entry_points", 0) for _sl, s in swept)
    ng = sum(s.get("no_guard", 0) for _sl, s in swept)
    no = sum(s.get("nonce_only", 0) for _sl, s in swept)
    su = sum(s.get("sensitive_unguarded", 0) for _sl, s in swept)
    zero_ep = [sl for sl, s in swept if s.get("entry_points", 0) == 0]
    print(f"\n(engine 8 스윕) 진입점 스윕 완주 {len(swept)}/{n_all}"
          f"  ·  진입점 {ep}개  ·  NO-GUARD {ng}  ·  nopriv+논스만 {no}"
          f"  ·  미가드∩민감객체 **{su}**")
    if zero_ep:
        print(f"  ⚠ 진입점 0으로 나온 대상 {len(zero_ep)}개 — '표면 없음'이 아니라 "
              f"'스윕이 못 봤다'일 수 있다(규칙 0-b): {', '.join(zero_ep[:8])}"
              + (" ..." if len(zero_ep) > 8 else ""))
    if not_swept:
        print(f"\n### 진입점 스윕 기록 없음 {len(not_swept)}건 — 후보가 0이어도 '안 봄'과 "
              f"'봤는데 없음'은 다른 말이다 ###")
        for sl in not_swept:
            print(f"  {sl}")
        print("  >>> 파이프라인을 다시 돌리거나(engine 8 이 자동 기록한다) "
              "`python scripts/guard_sweep.py <경로> --sensitive` 후 기록할 것")

    # ---- 라운드 요약 필수 항목 중 기계로 셀 수 있는 것 (직접 붙여넣기용) ----
    # 지난 라운드 리포트는 이 항목들을 4개 빠뜨린 채 GATE PASS 를 받았다. 사람이 쓰는 문장이었기
    # 때문이다. engine 7 커버리지는 게이트가 세기 때문에 빠진 적이 없다 — 나머지도 같게 만든다.
    print("\n--- 라운드 요약에 그대로 옮길 줄 (기계 생성) ---")
    print(f"Targets {n_all} / Candidates {total_open + total_confirmed + total_manual_fp} "
          f"/ Confirmed {total_confirmed} / Manual-FP {total_manual_fp} / UNREAD {total_unread}")
    print(f"진입점 스윕(§H-7c): 완주 {len(swept)}/{n_all}, 진입점 {ep}, NO-GUARD {ng}, "
          f"nopriv+논스만 {no}, 미가드∩민감객체 {su}")
    axis_line = ", ".join(f"{ax} {v[0]}/{v[1]}" for ax, v in sorted(axis_seen.items())) or "none"
    print(f"engine7 축(§H): {axis_line}")
    missing_ax = [a for a in ("sqli", "xss", "upload", "rce", "ssrf") if a not in axis_seen]
    print("고위험 클래스(§H) — 위 축 수치가 sqli/xss/upload/rce/ssrf 커버리지다"
          + ("." if not missing_ax else
             ". 이 라운드에 **후보 0** 이었던 축: " + ", ".join(missing_ax)
             + "  ← '0건'과 '안 봄'은 다른 말이므로, 요약에는 '축은 돌았고 별표 0' 으로 적는다."))

    if dup_detail:
        print(f"\n### 주의: 확정건과 같은 file:line 에 별도 레코드 {len(dup_detail)}건 ###")
        for slug, cid, tid, tstatus, fl, ln, cclass, tclass in dup_detail:
            same = "같은 클래스" if cclass == tclass else f"다른 클래스({tclass})"
            print(f"  {slug}  {fl}:{ln}  확정={cid} / 별도={tid} [{tstatus}] {same}")
        print("  >>> 같은 클래스면 십중팔구 중복이다 — 확정을 kb.record() 로 새로 쓰면 이렇게 된다")
        print("      (지문에 sink 문자열이 들어가서 엔진이 본 것과 사람이 쓴 것이 다른 id 가 된다).")
        print("      다음부터 kb.promote(vf) 로 **그 엔진 행을 제자리에서 승격**한다.")
        print("  >>> 다른 클래스면 정상일 수 있다(한 줄이 SQLi 이면서 XSS 일 수 있다) — 읽고 판단할 것.")
        print("  >>> 게이트를 막지는 않는다. 자동으로 닫으면 진짜 두 번째 결함을 숨기게 된다.")

    ok = total_unread == 0 and not cve_todo and not chain_todo and not not_swept
    parts = []
    parts.append("UNREAD=0" if total_unread == 0 else f"UNREAD={total_unread}")
    parts.append("CVE-DD=0" if not cve_todo else f"CVE-DD-MISSING={len(cve_todo)}")
    parts.append("CHAIN=0" if not chain_todo else f"CHAIN-MISSING={len(chain_todo)}")
    parts.append(f"SWEEP={len(swept)}/{n_all}" if not not_swept
                 else f"SWEEP-MISSING={len(not_swept)}")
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
        # Skip '#' comments and blanks, exactly like bulk_scan.py --file does. Without this
        # the picker's own header ("# 20/856 targets ...") and its per-target comment lines
        # were counted as SLUGS: the 2026-08-05 round reported 42 targets instead of 20 and
        # invented 22 SWEEP-MISSING rows whose names were run-together comment text. The two
        # tools have to agree on the format of the file they both consume.
        return [re.sub(r"\s+", "", s) for s in txt.splitlines()
                if s.strip() and not s.lstrip().startswith("#")]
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
