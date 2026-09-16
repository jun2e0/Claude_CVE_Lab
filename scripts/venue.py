#!/usr/bin/env python
"""Which venue takes this finding? — computes the submit.md header from the stored scope rules.

WHY THIS IS A SCRIPT AND NOT A JUDGEMENT CALL
---------------------------------------------
The rules were all written down in POC_FORMAT.md §3-3 and I still got the venue wrong twice in one
session, both times the same way: applying the gates out of order and concluding from whichever
piece of evidence I noticed first.

  wp-nested-pages          "Wordfence in scope: `editor` is an accepted Authentication Level"
                           -> `editor` is in the submission form's dropdown, but the scope document
                              excludes Administrator/Editor/Shop Manager BY NAME as PR:H.
  wp-remote-users-sync     "Wordfence lists Arbitrary Content Deletion as explicitly in scope"
                           -> true, and irrelevant at 6,000 installs: that type is in neither the
                              >=25 nor the >=500 tier, so it needed >=50,000.

Both facts were in the docs. Reading them in the right order is the part that failed, so that part
is now mechanical. This is the same reasoning that made the install band a hard error in
pick_targets.py and the chaining pass a gate in coverage_reconcile.py.

WHAT IT WILL NOT DO
-------------------
It never upgrades a finding. Conditions that need a human to read code - "reaches a sensitive
object", "full control over path AND extension", "site-wide stored XSS", "full site compromise" -
come back as CONDITIONAL with the exact sentence you have to satisfy. A venue is reported IN only
when nothing mechanical excludes it AND every condition attached to the type has been asserted with
--met. Patchstack bans submitters for "reports containing incorrect AI-generated assumptions", so
guessing on those conditions is not a neutral error here.

Usage:
  python scripts/venue.py --slug wp-remote-users-sync --type content-deletion \\
         --privilege subscriber --cvss 4.3
  python scripts/venue.py --slug some-plugin --type bac --privilege unauthenticated \\
         --cvss 7.5 --met sensitive-object
  python scripts/venue.py --list-types
"""
from __future__ import annotations

import argparse
import datetime as dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import wporg, mvdp, wordfence  # noqa: E402

# --------------------------------------------------------------------------- Patchstack mVDP
# When the target slug is a registered Patchstack managed-VDP program (mvdp.in_scope), several reports
# the STANDARD program rejects become submittable as mVDP reports: the contributor role is in scope
# for mVDP, and the "mVDP-only" types (SSRF, order/attachment IDOR, price/payment/order manipulation)
# are accepted with measurable security impact. These low-impact / explicitly-rejected types stay out
# even under mVDP (no measurable security impact):
MVDP_INELIGIBLE = {
    "open-redirect", "crlf", "csv-injection", "clickjacking", "enumeration", "info-disclosure",
    "fpd", "content-spoofing", "race-condition", "reorder", "cache-clear",
}

# ⛔ mVDP 등록은 CIA 임팩트 하한을 면제하지 않는다 (2026-08-24 실측: 아래 4건이 전부 동일 사유로 리젝 —
#   "Out of scope due to not reaching high enough confidentiality, integrity or availability" #scope):
#     photoberry-studio idor  4.3 C:L/I:N/A:N | planet-pay-payment idor 5.3 C:L/I:N/A:N (주문 IDOR)
#     sell-downloads     bac   4.3 C:L/I:N/A:N | booktics  price-manipulation 7.5 C:N/I:H/A:N (비즈니스 로직)
#   mVDP 는 '어떤 프로그램이 리포트를 받느냐'와 일부 역할/타입 관용만 넓힐 뿐, scope 섹션의 CIA 하한은 그대로다.
#   → 다음은 mVDP 여도 자동 IN 이 아니라 CONDITIONAL: (a) 가격/결제/주문 조작 타입, (b) 단일 Low CIA(CVSS<6.0,
#   보통 C:L/I:N/A:N = 4.3/5.3), (c) PII 단독/주문·첨부·예약 IDOR. 실제 C/I/A 상승을 코드로 보이지 못하면 제출 금지.
MVDP_IMPACT_GATED = {"price-manipulation", "payment-bypass", "order-manipulation"}
MVDP_CIA_FLOOR = 6.0

# ⛔ mVDP 는 역할(contributor)과 일부 타입(SSRF / 좁은 IDOR·BAC / 비-사이트와이드 stored XSS / 가격·결제·
#   주문 조작)만 넓힌다. 파일연산의 '임의성(arbitrariness)' 요건은 면제하지 않는다 — 범위외 원문에서
#   "Non-arbitrary LFI" 는 mVDP 로 열리는 "Not processed outside the mVDP program" 이 아니라 **"File
#   operations" 거부 섹션**에 있으므로 mVDP 에서도 거부된다. 아래 타입은 mVDP 등록이어도 path+extension
#   (및 동작하는 traversal) 조건을 그대로 건다.
#   (2026-08-28 실측: rootblox 1.0.6 미인증 LFI 가 리젝됨. 리젝 메시지는 일반 문구 'does not meet the
#    bug bounty rules' 였고 — 위 범위외 원문에서 일치하는 조항이 정확히 이것이다: '.php' 가 강제 append
#    되어 공격자가 확장자를 통제하지 못한다. 그 전 venue.py 는 mVDP 분기에서 이 조건을 재적용하지 않아
#    rootblox 를 mVDP-IN 으로 잘못 판정했고, 이 집합이 그 구멍을 막는다.)
MVDP_ARBITRARINESS_GATED = {"lfi", "rfi", "file-upload", "file-delete", "file-download"}

# --------------------------------------------------------------------------- freshness
# Patchstack drops plugins abandoned for years; a finding on a long-stale plugin is out of VDP scope
# regardless of its type/severity. Two dynamically-confirmed 2026-08-19 findings (wp-spam-question-
# filter 2020, book-now 2019) were wasted this way, so the gate is machine-checked at packaging too.
VDP_MAX_AGE_YEARS = 3.0


def stale_years(last_updated: str) -> float | None:
    """Years since wordpress.org last_updated (YYYY-MM-DD...), or None if the date is unparseable."""
    d = (last_updated or "")[:10]
    try:
        when = dt.date.fromisoformat(d)
    except ValueError:
        return None
    return (dt.date.today() - when).days / 365.25


# --------------------------------------------------------------------------- privilege
# Patchstack: "only Unauthenticated, Subscriber, Customer, and similar custom roles remain in scope
# for the standard program" + "Custom roles whose capabilities exceed those of a Subscriber or
# Customer" are rejected.
PS_OK_ROLES = {"unauthenticated", "subscriber", "customer"}
# Wordfence out-of-scope: "Any Vulnerability requiring PR:H to Exploit. Administrator, Editor, and
# Shop Manager roles, along with any other role that has the unfiltered_html capability" and "Any
# Vulnerability requiring mid-level authentication ... Contributor and Author".
WF_PRH = {"administrator", "editor", "shop_manager"}
WF_MID = {"contributor", "author"}

# --------------------------------------------------------------------------- Wordfence tiers
# Install-count floor depends on the vulnerability TYPE, and this is the gate that gets skipped.
WF_HIGH_THREAT = {           # >= 25 installs
    "arbitrary-php-upload", "arbitrary-php-read", "arbitrary-php-delete",
    "arbitrary-options-update", "rce", "authbypass-admin", "privesc-admin",
}
WF_COMMON_DANGEROUS = {"stored-xss", "sqli"}          # >= 500 installs
# The "all-other" floor depends on the researcher TIER (single source of truth: rt/wordfence.py).
# Default = standard (the user's tier, 2026-09-12); --wf-tier can lower it. Kept as a module alias
# for the standard value so external references / the --list-types label stay stable.
WF_ALL_REMAINING = wordfence.WF_TIERS["standard"]     # standard researcher
WF_TIER_NOTE = ("기본은 standard 티어(>=50,000). Resourceful >=10,000, 1337 >=500 — "
                "티어가 바뀌었으면 --wf-tier 로 지정하고 이 줄을 다시 읽을 것")

# Wordfence "Vulnerabilities Considered Out of Scope", by type.
WF_OUT = {
    "ssrf": "SSRF 는 명시적 스코프 제외",
    "blind-ssrf": "SSRF(blind 포함) 는 명시적 스코프 제외",
    "open-redirect": "Open Redirect 는 명시적 스코프 제외",
    "dos": "모든 DoS 취약점은 명시적 스코프 제외",
    "payment-bypass": "비즈니스 로직 결함(결제 우회) 은 명시적 스코프 제외",
    "price-manipulation": "비즈니스 로직 결함(가격 조작) 은 명시적 스코프 제외",
    "order-manipulation": "비즈니스 로직 결함(주문 흐름 악용) 은 명시적 스코프 제외",
    "api-key-read": "API Key 읽기/덮어쓰기/갱신은 명시적 스코프 제외",
    "private-post-access": "비공개/숨김/초안/대기중/비밀번호 보호 포스트 접근은 스코프 제외",
}

# --------------------------------------------------------------------------- Patchstack
# accepted types -> the condition that must ALSO hold (None = no extra condition).
PS_ACCEPTED = {
    "sqli": None,
    "rce": None,
    "poi": None,
    "file-upload": "경로와 확장자 모두를 완전히 제어 (legacy 확장자 .phtml 등만으로는 미달)",
    "file-delete": "경로와 확장자 모두를 완전히 제어",
    "file-download": "경로와 확장자 모두를 완전히 제어",
    "lfi": "경로와 확장자 모두를 완전히 제어 + 실제 동작하는 디렉터리 traversal "
           "(constrained-path / Windows 전용 우회는 미달)",
    "rfi": "경로와 확장자 모두를 완전히 제어",
    "settings-change": "사이트에 중대한 영향을 미치는 WordPress 옵션/설정이어야 함",
    "privesc": "contributor 이상의 권한으로 상승해야 함",
    "bac": "민감 객체(API 키/시크릿(영향 실증 필요), 패스워드 해시, 백업/SQL 파일)에 "
           "도달해야 함",
    "idor": "중대한 보안 영향이 있어야 함; PII 단독이거나 첨부파일/티켓/이벤트/"
            "주문/예약에 한정되면 mVDP 전용",
    "csrf": "수용 타입 중 하나의 쓰기 동작으로 체이닝되어야 함",
    "stored-xss": "사이트 전체 범위의 stored XSS (contributor 수준 아님, HTML-only 아님)",
    "reflected-xss": "JavaScript 실행이 있는 reflected XSS, nonce 가 관여하지 않아야 함",
    "dos": "사이트 전체를 다운/변조시켜야 하고, 어떤 환경에서든 재현 가능하며, "
           "과도한 입력량이나 정상 기능에 의존하면 안 됨",
}
# SSRF is OUT of the STANDARD Bug Bounty Program (Patchstack, per the guidelines the user relayed
# 2026-08-20b): "SSRF is no longer in scope for the standard Bug Bounty Program unless the report
# qualifies as a zero-day or targets mVDP-scope software." This SUPERSEDES the earlier "concrete impact
# is enough" reading — concrete impact (internal access / cloud metadata / internal port scan) now only
# feeds (a) the zero-day full-site-compromise bar or (b) an mVDP submission; it is not a standalone
# standard-program path. Zero-day (guideline 22.4) additionally requires FULL SITE COMPROMISE as
# Unauthenticated/Subscriber/Customer, which credential/oracle SSRF almost never reaches.
PS_SSRF = {"ssrf", "blind-ssrf"}
# Patchstack REJECT, by type. Keyed the same way so a type can be accepted-by-name and still fail.
PS_OUT = {
    "ssrf": "SSRF 는 표준 Bug Bounty 스코프에서 제외 — zero-day(full site compromise) 또는 "
            "mVDP 등록 소프트웨어만 예외. concrete impact(내부접근/메타데이터/포트스캔)는 mVDP/zero-day "
            "판단에 쓰일 뿐 표준 프로그램 통과는 아니다 → WPScan(또는 mVDP 등록 시 mVDP)",
    "blind-ssrf": "SSRF(blind 포함) 는 표준 Bug Bounty 스코프에서 제외 — zero-day 또는 mVDP 만 예외",
    "open-redirect": "Open redirect / 미검증 리다이렉트는 거부 대상",
    "crlf": "CRLF injection 은 거부 대상",
    "csv-injection": "CSV injection 은 거부 대상",
    "clickjacking": "clickjacking / cross-frame scripting 은 거부 대상",
    "enumeration": "열거(enumeration) 등 저영향 정보 노출은 거부 대상",
    "info-disclosure": "민감 데이터 노출 등 저영향 정보 노출은 거부 대상",
    "fpd": "full path disclosure 는 거부 대상",
    "content-spoofing": "content spoofing 은 거부 대상",
    "race-condition": "Race conditions / blind SSRF 는 거부 대상",
    "content-deletion": "콘텐츠 삭제는 수용 타입 목록에 없음 (file-deletion 항목은 DB 행이 아니라 "
                        "파일을 뜻함); 가장 가까운 BAC 는 민감 객체 조건 필요",
    # mVDP 전용
    "price-manipulation": "가격 조작(price tampering/manipulation) 은 mVDP 전용",
    "payment-bypass": "결제 우회(payment bypass) 는 mVDP 전용",
    "order-manipulation": "주문에 한정된 IDOR/BAC 는 mVDP 전용",
    "reorder": "데이터 재정렬, 캐시 삭제, 크론잡 수동 실행은 '정상 기능'으로 거부",
    "cache-clear": "데이터 재정렬, 캐시 삭제, 크론잡 수동 실행은 거부 대상",
}

ALL_TYPES = sorted(set(PS_ACCEPTED) | set(PS_OUT) | set(WF_OUT) | WF_HIGH_THREAT
                   | WF_COMMON_DANGEROUS | {"authbypass-admin", "privesc-admin"}
                   | set(wordfence.IMPACT_CLASSES) | set(wordfence.CRITICAL_UNCONDITIONAL))


def wf_threshold(vtype: str, priv: str = "unauthenticated",
                 tier: str = "standard") -> tuple[int, str]:
    """The install floor Wordfence applies to (THIS type × THIS privilege), and why.

    ⛔ Severity — and the floor — is a function of class AND privilege: the same high-impact class
    (SQLi, Stored XSS, Arbitrary File Read/Deletion, Privilege Escalation, Missing-Auth-to-critical)
    is Critical (>=25) when UNAUTHENTICATED and High (>=500) when Subscriber/Customer. Only the
    lower-severity "all-other" bucket depends on the researcher TIER (standard 50k / resourceful 10k
    / 1337 500). Single source of truth: rt/wordfence.severity_floor.
    """
    return wordfence.severity_floor(vtype, priv, tier)


def decide(slug: str, vtype: str, priv: str, cvss: float, installs: int,
           met: set[str], zero_day: bool, mvdp_in: bool = False, vector: str = "",
           precondition: str = "none", wf_tier: str = "standard",
           wf_oos_vendor: str | None = None) -> dict:
    ps: list[str] = []
    wf: list[str] = []
    ps_verdict = wf_verdict = "IN"
    ac_high = "AC:H" in vector.upper()
    _cia = _cia_values(vector)
    cia_all_minor = bool(_cia) and "H" not in _cia and "L" in _cia

    # ---------------- Patchstack ----------------
    if installs < 100:
        ps_verdict = "OUT"
        ps.append(f"(1) 설치수 {installs:,} < 100 → '100 미만은 항상 스코프 제외'")
    elif installs < 1000 and cvss < 8.5:
        ps_verdict = "OUT"
        ps.append(f"(1) 설치수 {installs:,} < 1,000 이고 CVSS {cvss} < 8.5 → mVDP 전용")
    else:
        ps.append(f"(1) 설치수 {installs:,} → 통과")

    if True:
        if priv not in PS_OK_ROLES:
            ps_verdict = "OUT"
            ps.append(f"(2) 권한 '{priv}' → Unauthenticated / Subscriber / Customer / "
                      f"동등 커스텀 역할만 표준 프로그램 스코프")
        else:
            ps.append(f"(2) 권한 '{priv}' → 통과")

    if True:
        if vtype in PS_SSRF:
            # SSRF is out of the STANDARD program; the only Patchstack paths are a zero-day (which also
            # requires FULL SITE COMPROMISE) or mVDP-scope software. Concrete impact feeds those, not the
            # standard program.
            if zero_day:
                ps_verdict = "CONDITIONAL" if ps_verdict != "OUT" else ps_verdict
                ps.append("(3) SSRF 는 표준 프로그램 제외 — zero-day(guideline 22.4)로만 표준 수용: 최신 "
                          "안정판·기본 설정·동작 익스플로잇 + **full site compromise**(미인증/구독자/고객). "
                          "SSRF 로 사이트 전체 장악을 실제로 보이는 경우만 해당(드묾) — 제3자 키/포트 오라클은 "
                          "미달. 아니면 mVDP 등록 여부를 확인.")
            else:
                ps_verdict = "OUT"
                ps.append(f"(3/4) {PS_OUT[vtype]}")
        elif vtype in PS_OUT:
            ps_verdict = "OUT"
            ps.append(f"(3/4) {PS_OUT[vtype]}")
        elif zero_day and vtype not in PS_ACCEPTED:
            ps_verdict = "CONDITIONAL" if ps_verdict != "OUT" else ps_verdict
            ps.append("(3) zero-day 경로(guideline 22.4): 최신 안정 버전, 기본 설정, "
                      "동작하는 익스플로잇, 사이트 전체 장악이 전부 필요. 네 가지 모두 확인할 것.")
        elif vtype in PS_ACCEPTED:
            cond = PS_ACCEPTED[vtype]
            if cond is None:
                ps.append(f"(3) '{vtype}' 는 추가 조건 없는 수용 타입")
            elif "conditions" in met or vtype in met or _cond_key(vtype) in met:
                ps.append(f"(3) '{vtype}' 수용됨; 조건 충족 확인: {cond}")
            else:
                ps_verdict = "CONDITIONAL" if ps_verdict != "OUT" else ps_verdict
                ps.append(f"(3) '{vtype}' 는 다음 조건을 만족해야만 수용: {cond}\n"
                          f"          → 코드를 읽어 확인한 뒤 --met {_cond_key(vtype)} 로 "
                          f"재실행")
        else:
            ps_verdict = "OUT"
            ps.append(f"(3) '{vtype}' 는 수용 타입 목록에 없음 — 목록은 닫혀 있다 "
                      f"(부재 = 제외). zero-day 주장 없음(--zero-day).")

    # Severity threshold: Patchstack rejects "Any report involving Attack Complexity: High (AC:H)".
    # Mechanically checkable only from the CVSS vector, so it fires only when --vector is supplied.
    if ac_high:
        ps_verdict = "OUT"
        ps.append("(S) CVSS 벡터 **AC:H** — Patchstack 심각도 문턱 'Any report involving Attack "
                  "Complexity: High' 에 해당하여 거부")
    elif not vector:
        ps.append("(S) ⚠ AC:H 심각도 게이트 미확인 — `--vector` 를 주면 확인됨 "
                  "(Patchstack 은 AC:H 를 자동 거부: 2FA 우회 등 password 필요 케이스가 대표)")

    # Severity threshold: "minor / insignificant" impact — no CIA component reaches High. The scope doc
    # rejects unauth one-Low (CVSS 5.3) and subscriber+ two-Low (5.4) / three-Low (6.3). Kept SOFT
    # (CONDITIONAL, not OUT) because a mis-scored vector should not silently bury a real finding; the
    # human clears it with --met cia_impact after showing real High impact or a chain to one.
    if cia_all_minor and ps_verdict != "OUT" and "cia_impact" not in met:
        ps_verdict = "CONDITIONAL"
        ps.append("(S2) C/I/A 가 전부 Low (High 없음) — Patchstack 심각도 문턱상 minor/insignificant "
                  "임팩트로 거부 대상 (미인증 1×Low=5.3 · subscriber+ 2×Low=5.4 / 3×Low=6.3). 실제 High "
                  "임팩트나 상위 임팩트로의 체이닝을 코드로 보이면 --met cia_impact 로 재실행")

    if ps_verdict != "OUT":
        ps.append("(5) 제출 요건: 영어, 최신 버전, 원격 공격자 HTTP PoC — "
                  "WP-CLI 전용 재현 절차는 거부 사유로 명시돼 있음")

    # ---------------- Patchstack mVDP ----------------
    # A separate route: registered mVDP software accepts contributor-role reports and the mVDP-only
    # types (SSRF / order-IDOR / payment-order-price manipulation) with measurable security impact.
    mvdp_verdict, mv = "N/A", []
    if mvdp_in:
        if ac_high:
            mvdp_verdict = "OUT"
            mv.append(f"`{slug}` 는 mVDP 등록이지만 CVSS 벡터 **AC:H** — 심각도 문턱상 mVDP 도 거부 "
                      f"('Any report involving Attack Complexity: High')")
        elif vtype in MVDP_INELIGIBLE:
            mvdp_verdict = "OUT"
            mv.append(f"`{slug}` 는 mVDP 등록 프로그램이지만 '{vtype}' 는 측정가능한 보안 임팩트가 "
                      f"없어 mVDP 도 제외")
        elif vtype in PS_SSRF and not ("ssrf_impact" in met or "cia_impact" in met):
            # ⛔ blind SSRF 는 mVDP 도 거부한다 (2026-09-04 실측: e2pdf <=1.32.43 SSRF 리젝 —
            # "The fetched response never reaches the attacker, so this is a blind server-side request
            #  forgery, which the program does not accept"). mVDP 가 SSRF 를 '측정가능한 보안 임팩트'
            # 조건으로 받는다는 말의 실제 의미는 **응답이 공격자에게 돌아오거나(non-blind, 내부 응답 읽기)
            # 상위 임팩트로 체이닝**될 때뿐이다. 응답이 안 돌아오는 blind SSRF 는 confidentiality 임팩트가
            # 없어 mVDP 하한 미달. (또 e2pdf 는 관리자가 PDF image 요소를 free-text 필드에 바인딩해야만
            # 트리거됨 → 아래 --precondition admin-config 게이트도 함께 걸린다.)
            mvdp_verdict = "CONDITIONAL"
            mv.append(f"`{slug}` 는 mVDP 등록이지만 '{vtype}' → **CONDITIONAL**. mVDP 가 SSRF 를 받는 것은 "
                      f"**non-blind**(응답이 공격자에게 도달=내부 응답 읽기) 또는 상위 임팩트 체이닝일 때뿐이다. "
                      f"응답이 공격자에게 안 돌아오는 **blind SSRF 는 mVDP 도 거부**한다 (2026-09-04 e2pdf 실측: "
                      f"'blind server-side request forgery, which the program does not accept').")
            mv.append("→ (a) 응답 본문/헤더/에러가 공격자에게 반사되어 내부 리소스를 실제로 *읽을* 수 있음을, "
                      "또는 (b) SSRF→credential/파일 도달·SSRF→RCE 등 상위 임팩트 체이닝을 코드로 실증한 뒤 "
                      "--met ssrf_impact (또는 cia_impact) 로 재실행. 실증 못 하면 blind → 제출 금지.")
        elif vtype in MVDP_ARBITRARINESS_GATED and not (
                "conditions" in met or vtype in met or _cond_key(vtype) in met):
            # mVDP 는 파일연산 임의성(경로+확장자) 요건을 면제하지 않는다 (범위외 원문 "File operations" 섹션).
            # 표준 경로처럼 조건을 재적용해 미충족이면 IN 이 아니라 CONDITIONAL 로 떨군다.
            mvdp_verdict = "CONDITIONAL"
            mv.append(f"`{slug}` 는 mVDP 등록이지만 '{vtype}' 의 파일연산 임의성 조건 미충족 → "
                      f"**CONDITIONAL**. mVDP 는 역할·일부 타입만 넓힐 뿐, 'Non-arbitrary LFI'(범위외 "
                      f"원문의 File operations 거부 섹션)는 그대로 적용한다: {PS_ACCEPTED[vtype]}")
            mv.append(f"→ 경로+확장자 완전제어(+동작하는 traversal, constrained-path/Windows 우회 제외)를 "
                      f"코드로 확인한 뒤 --met {_cond_key(vtype)} 로 재실행. 확인 못 하면 mVDP 포함 제출 금지 "
                      f"(2026-08-28 실측: rootblox 1.0.6 미인증 LFI 가 '.php' 강제 append 로 확장자 미제어 → 리젝).")
        elif vtype in MVDP_IMPACT_GATED or cvss < MVDP_CIA_FLOOR:
            # mVDP registration does NOT waive the scope-section CIA impact floor. Empirically (2026-08-24)
            # single-Low-CIA (CVSS<6, C:L/I:N/A:N) and business-logic price/order/payment manipulation are
            # rejected with "not reaching high enough confidentiality, integrity or availability."
            reason = (f"가격/결제/주문 조작 타입 '{vtype}'" if vtype in MVDP_IMPACT_GATED
                      else f"CVSS {cvss} < {MVDP_CIA_FLOOR} (단일 Low CIA 의심: C:L/I:N/A:N)")
            if "cia_impact" in met:
                mvdp_verdict = "IN"
                mv.append(f"`{slug}` mVDP 등록 + {reason} 이지만 --met cia_impact 로 실제 C/I/A 상승을 "
                          f"실증함 → 제출 가능. 실증 근거를 리포트 본문에 코드로 남길 것.")
            else:
                mvdp_verdict = "CONDITIONAL"
                mv.append(f"`{slug}` 는 mVDP 등록이지만 {reason} → **CONDITIONAL**. mVDP 도 scope 섹션의 "
                          f"CIA 임팩트 하한을 적용한다. 2026-08-24 실측: 단일 Low CIA / PII 단독 / 주문·첨부·"
                          f"예약 IDOR / 가격·결제·주문 조작 4건이 전부 *'not reaching high enough "
                          f"confidentiality, integrity or availability'* 로 리젝됨.")
                mv.append("→ 실제 C/I/A 상승(내부 인증정보 도달·권한상승·무결성 파괴 등)을 코드로 실증하지 "
                          "못하면 Patchstack(mVDP 포함)에 제출하지 말 것 — 그런 건은 WPScan 으로만. 실증했으면 "
                          "--met cia_impact 로 재실행.")
        else:
            mvdp_verdict = "IN"
            mv.append(f"`{slug}` 는 Patchstack mVDP 등록 프로그램 → mVDP 제출 가능 "
                      f"(스냅샷 {mvdp.load().get('fetched', '?')})")
            if ps_verdict == "OUT":
                mv.append("표준 프로그램이 거부한 사유(contributor+ 권한 / mVDP-전용 타입 등)는 "
                          "mVDP 에서 수용된다 — mVDP 는 contributor 역할과 SSRF·주문 IDOR·결제/가격/"
                          "주문 조작을 '측정가능한 보안 임팩트' 조건으로 받는다 (XP 미지급일 수 있음)")
            else:
                mv.append("표준 프로그램으로도 통과하지만 이 대상은 mVDP 등록이라 mVDP 로도 제출 가능")
            mv.append("제출 요건은 표준과 동일: 최신 버전 · 원격 HTTP PoC · 영어 · 측정가능한 임팩트")

    # ---------------- Wordfence ----------------
    # Vendor gate first — an out-of-scope vendor (Automattic/Yoast/Google/Facebook/SiteGround, and
    # WordPress core) is OUT no matter the type, tier, or severity.
    if wf_oos_vendor:
        wf_verdict = "OUT"
        wf.append(f"(0) 벤더 '{wf_oos_vendor}' 는 Wordfence 스코프에서 제외 — "
                  f"Automattic·Yoast·Google·Facebook·SiteGround·WordPress core 는 각자의 프로그램으로.")
    floor, tier = wf_threshold(vtype, priv, wf_tier)
    if installs < floor:
        if wf_verdict != "OUT":
            wf_verdict = "OUT"
        wf.append(f"(1) 설치수 {installs:,} < {floor:,} ({tier} 기준). {WF_TIER_NOTE}.")
    else:
        wf.append(f"(1) 설치수 {installs:,} >= {floor:,} ({tier}) → 통과")

    if True:
        if priv in WF_PRH:
            wf_verdict = "OUT"
            wf.append(f"(2) 권한 '{priv}' 는 PR:H — Administrator, Editor, Shop Manager 역할이 "
                      f"이 범주에 해당")
        elif priv in WF_MID:
            wf_verdict = "OUT"
            wf.append(f"(3) 권한 '{priv}' 는 중간 권한(mid-level) → 스코프 제외")
        else:
            wf.append(f"(2/3) 권한 '{priv}' → 통과")

    if vtype in WF_OUT:
        wf_verdict = "OUT"
        wf.append(f"(4) {WF_OUT[vtype]}")

    if cvss < 4.0:
        wf_verdict = "CONDITIONAL" if wf_verdict != "OUT" else wf_verdict
        wf.append(f"(5) CVSS {cvss} < 4.0 → 일반 오탐 의심 대상, 더 높은 임팩트로 "
                  f"전환할 수 있어야 함. 어떻게 전환하는지 명시하지 않으면 거부 예상.")

    if wf_verdict != "OUT":
        wf.append("(5) 'Common False Positive Reports' 에 해당하지 않는지 확인 — "
                  "nonce 규칙은 유효한 nonce 가 해당 action 을 보호하고 그 nonce 가 "
                  "저권한 사용자에게 노출되지 않을 때만 거부")

    # ---------------- 전역 게이트: 관리자 사전설정(non-default config) 의존 ----------------
    # ⛔ 트리거에 관리자가 non-default 설정을 해 놓아야 하는 결함은 '공격자 단독으로 도달 불가' → 자격 미달.
    # 2026-09-04 e2pdf SSRF 리젝: "reaching it at all requires an administrator to have bound a PDF image
    # element to a free-text field that anonymous visitors fill in." 기본 설정에서 미인증(또는 저권한)
    # 공격자가 스스로 트리거할 수 있어야 한다 (Patchstack zero-day 도 'default settings' 를 요구).
    if precondition == "admin-config":
        note = ("전역 게이트 — 이 결함은 **관리자가 non-default 설정을 해 두어야만** 트리거된다 "
                "(2026-09-04 e2pdf 실측 사유). 공격자 단독 도달이 아니므로 자격 미달로 본다. → "
                "기본 설정에서 저권한/미인증 공격자가 스스로 트리거하는 경로를 코드로 보이면 "
                "--precondition none 으로 재실행; 못 보이면 어느 프로그램에도 제출하지 말 것.")
        for _vd, _lst in ((ps_verdict, ps), (mvdp_verdict, mv), (wf_verdict, wf)):
            _lst.append("(P) " + note)
        if ps_verdict == "IN":
            ps_verdict = "CONDITIONAL"
        if mvdp_verdict == "IN":
            mvdp_verdict = "CONDITIONAL"
        if wf_verdict == "IN":
            wf_verdict = "CONDITIONAL"

    # ⛔ 저권한 도달이 '플러그인 nonce 통과'에 달려 있는데 그 nonce 가 주장 역할에게 실제 발급되는지 미확인.
    # nonce 는 권한체크가 아니라 CSRF 토큰이므로, 그 역할이 nonce 를 손에 넣을 경로가 없으면 nonce 자체가
    # 곧 게이트다 → 저권한 도달 불성립. 2026-09-09 sunshine-photo-cart SQLi 리젝: 'Step 2 not a valid step'
    # — 구독자가 `sunshine-delete-payment-method` nonce 를 얻을 경로가 코드 어디에도 없었다 (plugin 이 그
    # nonce 를 어떤 화면에도 wp_create_nonce 로 출력하지 않음). §G-11.
    if precondition == "nonce-gated":
        note = ("전역 게이트 — 이 결함의 저권한 도달이 **플러그인 nonce 통과에 달려 있다**. nonce 는 "
                "권한체크가 아니라 CSRF 토큰이라, 주장한 역할이 그것을 **실제로 발급받을 수 있어야** 도달이 "
                "성립한다 (2026-09-09 sunshine-photo-cart SQLi 리젝: 'Step 2 not a valid step' — 구독자가 "
                "`<action>` nonce 를 얻을 경로가 없었다). → `grep -rn \"wp_create_nonce('<action>')\\|data-nonce\" "
                "<plugin>` 로 그 nonce 가 **주장 역할이 로드할 수 있는 화면에 출력**되는지 확인하고(그 화면이 "
                "`current_user_can` 으로 상위 권한을 요구하면 도달 불가), 확인되면 --precondition none 으로 "
                "재실행; 어디에도 출력되지 않거나 상위권한 화면에서만 나오면 제출하지 말 것. ⛔ 동적검증에서 "
                "`wp_create_nonce()` 로 nonce 를 직접 만들어 넣지 말 것 — 실제 공격자가 못 하는 동작이다(§I-2 스텁 정직성).")
        for _vd, _lst in ((ps_verdict, ps), (mvdp_verdict, mv), (wf_verdict, wf)):
            _lst.append("(P) " + note)
        if ps_verdict == "IN":
            ps_verdict = "CONDITIONAL"
        if mvdp_verdict == "IN":
            mvdp_verdict = "CONDITIONAL"
        if wf_verdict == "IN":
            wf_verdict = "CONDITIONAL"

    return {"patchstack": (ps_verdict, ps), "patchstack_mvdp": (mvdp_verdict, mv),
            "wordfence": (wf_verdict, wf)}


def _cia_values(vector: str):
    """(C, I, A) as 'N'/'L'/'H' parsed from a CVSS 3.1 vector, or None if C/I/A aren't all present."""
    parts = {}
    for tok in (vector or "").upper().split("/"):
        k, _, v = tok.partition(":")
        if k and v:
            parts[k] = v
    if all(x in parts for x in ("C", "I", "A")):
        return parts["C"], parts["I"], parts["A"]
    return None


def _cond_key(vtype: str) -> str:
    return {"bac": "sensitive-object", "idor": "significant-impact",
            "file-upload": "path-and-extension", "file-delete": "path-and-extension",
            "file-download": "path-and-extension", "lfi": "path-and-extension",
            "rfi": "path-and-extension", "stored-xss": "site-wide",
            "reflected-xss": "js-execution-no-nonce", "privesc": "contributor-or-higher",
            "settings-change": "significant-impact", "csrf": "chains-to-accepted-write",
            "dos": "whole-site"}.get(vtype, vtype)


def render(slug: str, vtype: str, priv: str, cvss: float, installs: int, res: dict,
           kind: str = "plugin") -> str:
    ps_v, ps_r = res["patchstack"]
    mvdp_v, mvdp_r = res.get("patchstack_mvdp", ("N/A", []))
    wf_v, wf_r = res["wordfence"]
    ins = []
    if ps_v == "IN":
        ins.append("Patchstack")
    elif mvdp_v == "IN":
        ins.append("Patchstack (mVDP)")
    if wf_v == "IN":
        ins.append("Wordfence")
    ins.append("WPScan")           # WPScan has no accepted-type list and no install floor
    head = " + ".join(ins)

    L = [f"> ⚠ **VENUE / 제출처: {head}.**  "
         f"`{slug}` ({kind}) · **{installs:,} active installs** · {priv} · CVSS {cvss} · type `{vtype}`",
         ">",
         "> 게이트를 순서대로 적용한 결과다 (`python scripts/venue.py` 생성).",
         ">"]
    def bullet(reason: str) -> None:
        # Every physical line has to carry the '>' or the blockquote ends mid-list and the rest of
        # the header renders as body text.
        parts = reason.split("\n")
        L.append(f">   - {parts[0].rstrip()}")
        for cont in parts[1:]:
            L.append(f">     {cont.strip()}")

    L.append(f"> - **Patchstack (표준) — {ps_v}.**")
    for r in ps_r:
        bullet(r)
    if mvdp_v != "N/A":
        L.append(f"> - **Patchstack mVDP — {mvdp_v}.**")
        for r in mvdp_r:
            bullet(r)
    L.append(f"> - **Wordfence — {wf_v}.**")
    for r in wf_r:
        bullet(r)
    L.append("> - **WPScan — IN.** 수용 타입 목록도 설치수 문턱도 없다. "
             "단 Editor+ 는 **멀티사이트에서 악용 가능해야** 접수된다.")
    L.append(">")
    # ⛔ 저권한(로그인) 주장이면 nonce 도달성을 항상 되묻는다 (2026-09-09 sunshine-photo-cart SQLi 리젝:
    #   'Step 2 not a valid step' — 구독자가 핸들러 nonce 를 얻을 경로가 없었는데 '도달 가능'으로 과대주장).
    _plow = (priv or "").lower()
    if (any(r in _plow for r in ("subscriber", "구독자", "contributor", "기여자",
                                 "author", "글쓴이", "customer", "고객"))
            and "unauth" not in _plow and "미인증" not in _plow):
        L.append("> ⛔ **저권한 주장 필수확인 (§G-11):** 이 역할의 도달이 **nonce 통과에 달려 있다면**, 그 정확한 "
                 "nonce action 문자열이 **이 역할이 로드할 수 있는 화면**에 `wp_create_nonce`/`data-nonce` 로 "
                 "출력되는지 `grep` 으로 확인했나? 출력 지점이 없거나 상위권한(`current_user_can`) 화면에서만 나오면 "
                 "nonce 가 곧 게이트 → 이 역할로는 **도달 불가**다. 확실치 않으면 `--precondition nonce-gated` 로 "
                 "재실행해 CONDITIONAL 로 묶는다. ⛔ 동적검증에서 `wp_create_nonce()` 로 nonce 를 직접 만들어 넣지 "
                 "말 것 — 실제 공격자가 못 하는 동작이다(§I-2). (2026-09-09 sunshine-photo-cart SQLi 'Step 2 not a "
                 "valid step' 리젝.)")
        L.append(">")
    # ⛔ 제출 전 필수 중복검사 (2026-08-24: builderius SSRF 가 duplicate 로 리젝됨 — 당시 dup-check 는
    #   NVD 만 조회해서 Patchstack DB 에 이미 있던 중복을 못 걸렀다). NVD-only 로는 부족하다: 최근
    #   Patchstack/Wordfence 리포트는 CVE 발급 전이라 NVD 에 없다 → 반드시 venue DB 를 직접 확인한다.
    L.append("> ⛔ **제출 전 중복검사 필수 — 아래 4곳을 전부 확인**한다. 하나라도 같은 slug+타입 리포트가 "
             "있으면 duplicate → 제출하지 않는다 (NVD-only 는 불충분: 최근 리포트는 CVE 발급 전이라 NVD 에 없다).")
    L.append(f">   - Patchstack DB: https://patchstack.com/database/wordpress/plugin/{slug}/  (⛔ `/search?...` 는 JS SPA라 fetch 404 — 이 per-plugin URL 을 브라우저로 연다)")
    L.append(f">   - WPScan: https://wpscan.com/plugin/{slug}/  (WebFetch 는 403 → 브라우저/WebSearch 로 확인)")
    L.append(f">   - Wordfence: https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/{slug}/")
    L.append(f">   - NVD/CVE: python scripts/cve_check.py --quick <finding-id>  (+ WebSearch '{slug} vulnerability CVE')")
    L.append(">")
    L.append("> 아래 세 섹션은 venue 판정과 무관하게 **전부 완전히 채운다** "
             "(사용자가 제출처를 직접 고른다).")
    if "CONDITIONAL" in (ps_v, mvdp_v, wf_v):
        L.append(">")
        L.append("> ⛔ **CONDITIONAL 은 '된다'가 아니다.** 위에 적힌 조건을 코드로 확인하기 전에는 "
                 "제출하지 않는다 — Patchstack 은 *'reports containing incorrect AI-generated "
                 "assumptions'* 를 **자동 1주 밴** 사유로 명시한다.")
    return "\n".join(L)


def main() -> int:
    ap = argparse.ArgumentParser(description="Compute the submit.md VENUE header from stored rules")
    ap.add_argument("--slug", help="wordpress.org plugin slug (install count is fetched)")
    ap.add_argument("--type", dest="vtype", help="canonical vulnerability type (--list-types)")
    ap.add_argument("--privilege", default="unauthenticated",
                    help="lowest role that can exploit it (unauthenticated/subscriber/customer/"
                         "contributor/author/editor/shop_manager/administrator)")
    ap.add_argument("--cvss", type=float, default=0.0)
    ap.add_argument("--vector", default="",
                    help="CVSS 3.1 vector (예: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H) — 'AC:H' 심각도 "
                         "게이트를 켠다. 생략하면 그 게이트는 '미확인'으로 안내만 하고 건너뛴다")
    ap.add_argument("--installs", type=int, default=-1,
                    help="override the fetched install count (offline use)")
    ap.add_argument("--last-updated", default="",
                    help="override the fetched last_updated (YYYY-MM-DD) for the freshness gate "
                         "(offline use)")
    ap.add_argument("--met", default="",
                    help="comma-separated condition keys you have VERIFIED by reading the code")
    ap.add_argument("--zero-day", action="store_true",
                    help="claim Patchstack's guideline 22.4 path (full site compromise)")
    ap.add_argument("--precondition", default="none",
                    choices=["none", "admin-config", "nonce-gated"],
                    help="admin-config = 트리거에 관리자의 non-default 설정이 필요함 (공격자 단독 도달 불가). "
                         "nonce-gated = 저권한 도달이 플러그인 nonce 통과에 달려 있음 (그 nonce 가 주장 역할에게 "
                         "실제 발급되는지 미확인). 둘 다 설정하면 모든 venue 를 CONDITIONAL 로 떨군다 "
                         "(admin-config: 2026-09-04 e2pdf / nonce-gated: 2026-09-09 sunshine-photo-cart 리젝 사유)")
    ap.add_argument("--wf-tier", default="standard", choices=["standard", "resourceful", "1337"],
                    help="Wordfence 리서처 티어 — 'All Other' 타입의 설치수 하한을 정한다 "
                         "(standard 50,000 / resourceful 10,000 / 1337 500). 기본 standard "
                         "(사용자 티어, 2026-09-12). High Threat(>=25)·Common&Dangerous(>=500)는 티어 무관.")
    ap.add_argument("--list-types", action="store_true")
    a = ap.parse_args()

    if a.list_types:
        print("canonical types:")
        for t in ALL_TYPES:
            tags = []
            if t in PS_ACCEPTED:
                tags.append("PS-accepted" + ("*" if PS_ACCEPTED[t] else ""))
            if t in PS_SSRF:
                tags.append("PS-zeroday/mVDP-only")
            elif t in PS_OUT:
                tags.append("PS-reject")
            if t in WF_OUT:
                tags.append("WF-reject")
            elif t in wordfence.CRITICAL_UNCONDITIONAL:
                tags.append("WF Critical>=25")
            elif t in wordfence.IMPACT_CLASSES:
                # severity = class × privilege: Critical (>=25) unauth, High (>=500) sub/customer
                tags.append("WF unauth>=25 / sub-cust>=500")
            print(f"  {t:<22} {', '.join(tags) or 'WF all-other>=50000 (tier)'}")
        print("\n* = accepted only if an extra condition holds; venue.py will say which.")
        return 0

    if not a.slug or not a.vtype:
        ap.error("--slug and --type are required (or use --list-types)")
    if a.vtype not in ALL_TYPES:
        ap.error(f"unknown type {a.vtype!r}; run --list-types")

    installs = a.installs
    last_updated = a.last_updated
    kind = "plugin"
    author_profile = author_html = ""
    if installs < 0 or not last_updated:
        try:
            # get_target_info tries the plugin API, then the themes API — so a theme slug
            # (e.g. an mVDP-scope theme like `astra`) resolves its install count/freshness too.
            info = wporg.get_target_info(a.slug)
            kind = info.kind
            author_profile = info.author_profile
            author_html = info.author
            if installs < 0:
                installs = info.active_installs
            if not last_updated:
                last_updated = info.last_updated
        except Exception as e:  # noqa: BLE001
            if installs < 0:
                print(f"[!] could not fetch install count for {a.slug!r}: {e}")
                print("    pass --installs N to continue offline")
                return 2
            print(f"[!] could not fetch last_updated for {a.slug!r}: {e}; freshness gate skipped "
                  "(pass --last-updated YYYY-MM-DD to check it offline)")

    # Freshness gate (Patchstack VDP scope): a plugin abandoned VDP_MAX_AGE_YEARS+ is out of scope.
    age = stale_years(last_updated)
    if age is not None and age >= VDP_MAX_AGE_YEARS:
        print(f"> ⛔ **PATCHSTACK VDP 스코프 제외 — 플러그인 {age:.1f}년 방치** "
              f"(last_updated {last_updated[:10]}; 기준 {VDP_MAX_AGE_YEARS:g}년). "
              f"Patchstack 은 오래 방치된 플러그인의 제보를 받지 않음; "
              f"WPScan/CVE 로 경로를 바꿀 것.\n")

    mvdp_in = mvdp.in_scope(a.slug)
    oos_vendor = wordfence.is_oos_vendor(author_profile, author_html)
    res = decide(a.slug, a.vtype, a.privilege.lower(), a.cvss, installs,
                 {x.strip() for x in a.met.split(",") if x.strip()}, a.zero_day, mvdp_in, a.vector,
                 a.precondition, a.wf_tier, oos_vendor)
    print(render(a.slug, a.vtype, a.privilege.lower(), a.cvss, installs, res, kind))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
