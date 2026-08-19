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

from rt import wporg  # noqa: E402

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
WF_ALL_REMAINING = 50_000                             # standard researcher
WF_TIER_NOTE = ("Resourceful researcher tier >=10,000, 1337 tier >=500 - if you hold one of those, "
                "re-read this line")

# Wordfence "Vulnerabilities Considered Out of Scope", by type.
WF_OUT = {
    "ssrf": "Server-Side Request Forgery is explicitly out of scope",
    "open-redirect": "Open Redirect is explicitly out of scope",
    "dos": "All DoS Vulnerabilities are explicitly out of scope",
    "payment-bypass": "Business Logic Flaws (payment bypasses) are explicitly out of scope",
    "price-manipulation": "Business Logic Flaws (pricing manipulation) are explicitly out of scope",
    "order-manipulation": "Business Logic Flaws (order workflow abuse) are explicitly out of scope",
    "api-key-read": "API Key Updates/Overwrites/Reads is explicitly out of scope",
    "private-post-access": "Private/Hidden/Draft/Pending/Password Protected Post Access is out of scope",
}

# --------------------------------------------------------------------------- Patchstack
# accepted types -> the condition that must ALSO hold (None = no extra condition).
PS_ACCEPTED = {
    "sqli": None,
    "rce": None,
    "poi": None,
    "file-upload": "full control over the path AND extension",
    "file-delete": "full control over the path AND extension",
    "file-download": "full control over the path AND extension",
    "lfi": "full control over the path AND extension",
    "rfi": "full control over the path AND extension",
    "settings-change": "WordPress options or settings with significant impact on the site",
    "privesc": "must lead to contributor access or higher",
    "bac": "must reach a significant/sensitive object - API keys or secrets (with demonstrated "
           "impact), password hashes, or backup/SQL files",
    "idor": "must lead to significant security impact; PII alone, or attachments/tickets/events/"
            "orders/appointments, are mVDP-only",
    "csrf": "must chain into one of the accepted write actions",
    "stored-xss": "site-wide stored XSS (not contributor-level, not HTML-only)",
    "reflected-xss": "reflected XSS with JavaScript execution, and NOT involving a nonce",
    "dos": "must crash or deface the ENTIRE site, be demonstrable on any environment, and not "
           "depend on excessive input volume or expected functionality",
}
# Patchstack REJECT, by type. Keyed the same way so a type can be accepted-by-name and still fail.
PS_OUT = {
    "blind-ssrf": "'Race conditions and blind SSRF' are rejected",
    "ssrf": "SSRF is not on the accepted-type list; a READ-SSRF can still qualify via the "
            "zero-day path (guideline 22.4) - see --zero-day",
    "open-redirect": "'Open redirects ... unvalidated redirects' are rejected",
    "crlf": "CRLF injection is rejected",
    "csv-injection": "CSV injection is rejected",
    "clickjacking": "clickjacking / cross-frame scripting are rejected",
    "enumeration": "'enumeration ... and similar low-impact information disclosures' are rejected",
    "info-disclosure": "'Sensitive data exposure ... and similar low-impact information "
                       "disclosures' are rejected",
    "fpd": "full path disclosure is rejected",
    "content-spoofing": "content spoofing is rejected",
    "race-condition": "'Race conditions and blind SSRF' are rejected",
    "content-deletion": "content deletion is not on the accepted-type list (the file-deletion entry "
                        "is about FILES, not database rows), and the closest fit - Broken access "
                        "control - requires a sensitive object",
    # mVDP-only categories
    "price-manipulation": "'Price tampering or price manipulation' is mVDP-only",
    "payment-bypass": "'Payment bypass' is mVDP-only",
    "order-manipulation": "IDOR/BAC limited to orders is mVDP-only",
    "reorder": "'Re-ordering data, clearing cache, or manually triggering cronjobs' is rejected as "
               "expected functionality",
    "cache-clear": "'Re-ordering data, clearing cache, or manually triggering cronjobs' is rejected",
}

ALL_TYPES = sorted(set(PS_ACCEPTED) | set(PS_OUT) | set(WF_OUT) | WF_HIGH_THREAT
                   | WF_COMMON_DANGEROUS | {"authbypass-admin", "privesc-admin"})


def wf_threshold(vtype: str) -> tuple[int, str]:
    """The install floor Wordfence applies to THIS type, and why."""
    if vtype in WF_HIGH_THREAT:
        return 25, "High Threat tier"
    if vtype in WF_COMMON_DANGEROUS:
        return 500, "Common and Dangerous tier"
    return WF_ALL_REMAINING, "All Remaining In-Scope tier"


def decide(slug: str, vtype: str, priv: str, cvss: float, installs: int,
           met: set[str], zero_day: bool) -> dict:
    ps: list[str] = []
    wf: list[str] = []
    ps_verdict = wf_verdict = "IN"

    # ---------------- Patchstack ----------------
    if installs < 100:
        ps_verdict = "OUT"
        ps.append(f"(1) installs {installs:,} < 100 -> 'Fewer than 100 active installations is "
                  f"always out of scope'")
    elif installs < 1000 and cvss < 8.5:
        ps_verdict = "OUT"
        ps.append(f"(1) installs {installs:,} < 1,000 and CVSS {cvss} < 8.5 -> mVDP only")
    else:
        ps.append(f"(1) installs {installs:,} -> passes")

    if True:
        if priv not in PS_OK_ROLES:
            ps_verdict = "OUT"
            ps.append(f"(2) privilege '{priv}' -> only Unauthenticated / Subscriber / Customer / "
                      f"equivalent custom roles are in scope for the standard program")
        else:
            ps.append(f"(2) privilege '{priv}' -> passes")

    if True:
        if vtype in PS_OUT and not (zero_day and vtype == "ssrf"):
            ps_verdict = "OUT"
            ps.append(f"(3/4) {PS_OUT[vtype]}")
        elif zero_day and vtype not in PS_ACCEPTED:
            ps_verdict = "CONDITIONAL" if ps_verdict != "OUT" else ps_verdict
            ps.append("(3) zero-day path (guideline 22.4): needs latest stable version, DEFAULT "
                      "settings, a working exploit, and FULL SITE COMPROMISE. Verify all four.")
        elif vtype in PS_ACCEPTED:
            cond = PS_ACCEPTED[vtype]
            if cond is None:
                ps.append(f"(3) '{vtype}' is an accepted type with no extra condition")
            elif "conditions" in met or vtype in met or _cond_key(vtype) in met:
                ps.append(f"(3) '{vtype}' accepted; condition asserted met: {cond}")
            else:
                ps_verdict = "CONDITIONAL" if ps_verdict != "OUT" else ps_verdict
                ps.append(f"(3) '{vtype}' is accepted ONLY IF: {cond}\n"
                          f"          -> re-run with --met {_cond_key(vtype)} once you have "
                          f"verified that by reading the code")
        else:
            ps_verdict = "OUT"
            ps.append(f"(3) '{vtype}' is not on the accepted-type list, and the list is CLOSED "
                      f"(absence = exclusion). No zero-day claim was made (--zero-day).")

    if ps_verdict != "OUT":
        ps.append("(5) submission requirements: English, latest version, and a REMOTE-ATTACKER "
                  "HTTP PoC - WP-CLI-only reproduction steps are a listed rejection reason")

    # ---------------- Wordfence ----------------
    floor, tier = wf_threshold(vtype)
    if installs < floor:
        wf_verdict = "OUT"
        wf.append(f"(1) installs {installs:,} < {floor:,} required by the {tier}. {WF_TIER_NOTE}.")
    else:
        wf.append(f"(1) installs {installs:,} >= {floor:,} ({tier}) -> passes")

    if True:
        if priv in WF_PRH:
            wf_verdict = "OUT"
            wf.append(f"(2) privilege '{priv}' is PR:H - 'Administrator, Editor, and Shop Manager "
                      f"roles ... fall into this category'")
        elif priv in WF_MID:
            wf_verdict = "OUT"
            wf.append(f"(3) privilege '{priv}' is mid-level authentication -> out of scope")
        else:
            wf.append(f"(2/3) privilege '{priv}' -> passes")

    if vtype in WF_OUT:
        wf_verdict = "OUT"
        wf.append(f"(4) {WF_OUT[vtype]}")

    if cvss < 4.0:
        wf_verdict = "CONDITIONAL" if wf_verdict != "OUT" else wf_verdict
        wf.append(f"(5) CVSS {cvss} < 4.0 -> common false positive UNLESS it can be leveraged to "
                  f"a higher impact. Say which, or expect a reject.")

    if wf_verdict != "OUT":
        wf.append("(5) also confirm it is not in 'Common False Positive Reports' - the nonce rule "
                  "rejects only when a valid nonce protects the action AND that nonce is not "
                  "exposed to lower-privileged users")

    return {"patchstack": (ps_verdict, ps), "wordfence": (wf_verdict, wf)}


def _cond_key(vtype: str) -> str:
    return {"bac": "sensitive-object", "idor": "significant-impact",
            "file-upload": "path-and-extension", "file-delete": "path-and-extension",
            "file-download": "path-and-extension", "lfi": "path-and-extension",
            "rfi": "path-and-extension", "stored-xss": "site-wide",
            "reflected-xss": "js-execution-no-nonce", "privesc": "contributor-or-higher",
            "settings-change": "significant-impact", "csrf": "chains-to-accepted-write",
            "dos": "whole-site"}.get(vtype, vtype)


def render(slug: str, vtype: str, priv: str, cvss: float, installs: int, res: dict) -> str:
    ps_v, ps_r = res["patchstack"]
    wf_v, wf_r = res["wordfence"]
    ins = []
    if ps_v == "IN":
        ins.append("Patchstack")
    if wf_v == "IN":
        ins.append("Wordfence")
    ins.append("WPScan")           # WPScan has no accepted-type list and no install floor
    head = " + ".join(ins)

    L = [f"> ⚠ **VENUE / 제출처: {head}.**  "
         f"`{slug}` · **{installs:,} active installs** · {priv} · CVSS {cvss} · type `{vtype}`",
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

    L.append(f"> - **Patchstack — {ps_v}.**")
    for r in ps_r:
        bullet(r)
    L.append(f"> - **Wordfence — {wf_v}.**")
    for r in wf_r:
        bullet(r)
    L.append("> - **WPScan — IN.** 수용 타입 목록도 설치수 문턱도 없다. "
             "단 Editor+ 는 **멀티사이트에서 악용 가능해야** 접수된다.")
    L.append(">")
    L.append("> 아래 세 섹션은 venue 판정과 무관하게 **전부 완전히 채운다** "
             "(사용자가 제출처를 직접 고른다).")
    if "CONDITIONAL" in (ps_v, wf_v):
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
    ap.add_argument("--installs", type=int, default=-1,
                    help="override the fetched install count (offline use)")
    ap.add_argument("--last-updated", default="",
                    help="override the fetched last_updated (YYYY-MM-DD) for the freshness gate "
                         "(offline use)")
    ap.add_argument("--met", default="",
                    help="comma-separated condition keys you have VERIFIED by reading the code")
    ap.add_argument("--zero-day", action="store_true",
                    help="claim Patchstack's guideline 22.4 path (full site compromise)")
    ap.add_argument("--list-types", action="store_true")
    a = ap.parse_args()

    if a.list_types:
        print("canonical types:")
        for t in ALL_TYPES:
            tags = []
            if t in PS_ACCEPTED:
                tags.append("PS-accepted" + ("*" if PS_ACCEPTED[t] else ""))
            if t in PS_OUT:
                tags.append("PS-reject")
            if t in WF_HIGH_THREAT:
                tags.append("WF>=25")
            if t in WF_COMMON_DANGEROUS:
                tags.append("WF>=500")
            if t in WF_OUT:
                tags.append("WF-reject")
            print(f"  {t:<22} {', '.join(tags) or 'WF>=50000'}")
        print("\n* = accepted only if an extra condition holds; venue.py will say which.")
        return 0

    if not a.slug or not a.vtype:
        ap.error("--slug and --type are required (or use --list-types)")
    if a.vtype not in ALL_TYPES:
        ap.error(f"unknown type {a.vtype!r}; run --list-types")

    installs = a.installs
    last_updated = a.last_updated
    if installs < 0 or not last_updated:
        try:
            info = wporg.get_plugin_info(a.slug)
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
        print(f"> ⛔ **OUT OF PATCHSTACK VDP SCOPE — plugin abandoned {age:.1f} years** "
              f"(last_updated {last_updated[:10]}; threshold {VDP_MAX_AGE_YEARS:g}y). "
              f"Patchstack does not accept findings on long-stale plugins; route to WPScan/CVE "
              f"instead and do not open a Patchstack report.\n")

    res = decide(a.slug, a.vtype, a.privilege.lower(), a.cvss, installs,
                 {x.strip() for x in a.met.split(",") if x.strip()}, a.zero_day)
    print(render(a.slug, a.vtype, a.privilege.lower(), a.cvss, installs, res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
