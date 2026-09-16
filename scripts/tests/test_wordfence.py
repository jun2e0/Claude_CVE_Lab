#!/usr/bin/env python
"""Regression for `wordfence모드` — rt/wordfence.py scope logic + its wiring into venue/pick_targets.

Wordfence's scope is NOT WPScan's or Patchstack's, and its install floor depends on the vuln TYPE
and the researcher TIER. The dangerous failure is claiming a finding is in scope when the band+tier
put it out (the exact class of error venue.py exists to prevent), so the boundary cases — a type
that clears one tier but not another, the always-out classes, the vendor gate — are what matter.

Run:  python scripts/tests/test_wordfence.py
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import wordfence as wf  # noqa: E402
import venue  # noqa: E402

FAILS = []


def check(name, got, want):
    ok = got == want
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f"  got={got!r} want={want!r}"))
    if not ok:
        FAILS.append(name)


def main() -> int:
    # ---- tier floors -----------------------------------------------------------------------
    print("tier floors")
    check("standard floor is 50,000", wf.tier_floor("standard"), 50_000)
    check("resourceful floor is 10,000", wf.tier_floor("resourceful"), 10_000)
    check("1337 floor is 500", wf.tier_floor("1337"), 500)
    check("unknown tier falls back to standard", wf.tier_floor("nope"), 50_000)

    # ---- scope_crosshair: the band-vs-tier interaction the user flagged --------------------
    print("\ncrosshair — band 25-10,000 @ standard (the user's example)")
    c = wf.scope_crosshair(25, 10_000, "standard")
    check("Critical (unauthenticated) covers the whole band (floor 25 = band min)",
          c["critical"]["subband"], (25, 10_000))
    check("High (Subscriber/Customer) only the >=500 slice",
          c["high"]["subband"], (500, 10_000))
    check("All-other is OUT for this band (standard floor 50k > 10k)",
          c["all_remaining"]["subband"], None)

    print("\ncrosshair — band 50,000-2,000,000 @ standard (everything in scope)")
    c2 = wf.scope_crosshair(50_000, 2_000_000, "standard")
    check("Critical whole band", c2["critical"]["subband"], (50_000, 2_000_000))
    check("High whole band", c2["high"]["subband"], (50_000, 2_000_000))
    check("All-other now in scope (>=50k)", c2["all_remaining"]["subband"], (50_000, 2_000_000))

    print("\ncrosshair — tier changes the all-other floor (band 20,000-30,000)")
    check("standard: all-other OUT (50k > 30k)",
          wf.scope_crosshair(20_000, 30_000, "standard")["all_remaining"]["subband"], None)
    check("resourceful: all-other IN (10k floor, whole band)",
          wf.scope_crosshair(20_000, 30_000, "resourceful")["all_remaining"]["subband"], (20_000, 30_000))

    # render must not crash and must mention the always-out classes (guidance is load-bearing)
    txt = wf.render_crosshair(25, 10_000, "standard")
    check("render mentions SSRF as always-out", "SSRF" in txt, True)
    check("render mentions the vendor exclusion", "Automattic" in txt, True)
    # the hunt-only-in-scope focus directive (user directive 2026-09-12) must be carried
    check("render carries the FOCUS directive (hunt only in-scope, skip WPScan-only)",
          "FOCUS" in txt and "WPScan-only" in txt, True)
    # the (class × privilege) split the user relayed 2026-09-16 must be visible in the crosshair
    check("render shows the privilege split (Critical = UNAUTHENTICATED, High = Subscriber/Customer)",
          "UNAUTHENTICATED" in txt and "Subscriber/Customer" in txt, True)
    check("render lists unauth SQLi & Stored XSS as Critical (>=25, not >=500)",
          "SQL Injection" in txt and "Stored Cross-Site Scripting" in txt, True)

    # ---- out-of-scope vendor detection -----------------------------------------------------
    print("\nvendor gate (match the wordpress.org profile slug, not a display name)")
    check("automattic profile URL -> Automattic",
          wf.is_oos_vendor("https://profiles.wordpress.org/automattic/"), "Automattic")
    check("yoast in an author-HTML anchor -> Yoast",
          wf.is_oos_vendor("", '<a href="https://profiles.wordpress.org/yoast/">Team Yoast</a>'), "Yoast")
    check("google profile -> Google",
          wf.is_oos_vendor("https://profiles.wordpress.org/google/"), "Google")
    check("an unrelated indie author -> None (not swept up)",
          wf.is_oos_vendor("https://profiles.wordpress.org/someindiedev/"), None)
    check("empty author info -> None", wf.is_oos_vendor("", ""), None)
    # a display name that merely contains 'google' must NOT match — only the profile slug counts
    check("author display name containing 'google' but a different profile -> None",
          wf.is_oos_vendor("https://profiles.wordpress.org/mapsguru/", "Google Maps Helper by mapsguru"),
          None)

    # ---- venue wiring: tier floor + vendor gate --------------------------------------------
    print("\nvenue.decide honours --wf-tier and the vendor gate")

    def wfv(vtype, priv, cvss, installs, tier="standard", oos=None):
        return venue.decide("x", vtype, priv, cvss, installs, set(), False, False, "", "none",
                            tier, oos)["wordfence"][0]

    # content-deletion is an all-other type -> needs the tier floor.
    check("content-deletion @ 6,000 is OUT at standard (needs 50k)",
          wfv("content-deletion", "subscriber", 4.3, 6_000, "standard"), "OUT")
    check("content-deletion @ 6,000 is IN at 1337 tier (floor 500)",
          wfv("content-deletion", "subscriber", 4.3, 6_000, "1337"), "IN")
    check("content-deletion @ 6,000 still OUT at resourceful (floor 10k)",
          wfv("content-deletion", "subscriber", 4.3, 6_000, "resourceful"), "OUT")
    # Unauthenticated high-impact is Critical (>=25) regardless of tier.
    check("RCE @ 30 unauth is IN regardless of tier (Critical >=25)",
          wfv("rce", "unauthenticated", 9.8, 30, "standard"), "IN")
    # vendor gate overrides an otherwise-IN finding.
    check("SQLi @ 200k unauth is IN by default",
          wfv("sqli", "unauthenticated", 8.8, 200_000), "IN")
    check("same SQLi is OUT when the vendor is out of scope",
          wfv("sqli", "unauthenticated", 8.8, 200_000, oos="Automattic"), "OUT")

    # ---- the exact 2026-09-16 bug: severity = class × PRIVILEGE ----------------------------
    print("\nprivilege split — unauth SQLi/Stored XSS are Critical (>=25), not flat >=500")
    check("unauth SQLi @ 100 installs is IN (Critical >=25 — was wrongly OUT before the fix)",
          wfv("sqli", "unauthenticated", 8.8, 100, "standard"), "IN")
    check("unauth Stored XSS @ 100 installs is IN (Critical >=25)",
          wfv("stored-xss", "unauthenticated", 6.1, 100, "standard"), "IN")
    check("unauth Arbitrary File Read @ 100 is IN (any file, Critical >=25 — no PHP qualifier)",
          wfv("arbitrary-file-read", "unauthenticated", 7.5, 100, "standard"), "IN")
    check("Subscriber SQLi @ 100 installs is OUT (High needs >=500)",
          wfv("sqli", "subscriber", 8.8, 100, "standard"), "OUT")
    check("Subscriber SQLi @ 600 installs is IN (High >=500)",
          wfv("sqli", "subscriber", 8.8, 600, "standard"), "IN")

    # wf_threshold is now (type × privilege). All-other types still ride the tier floor.
    check("wf_threshold(content-deletion, subscriber, 1337) floor is 500 (all-other, tier floor)",
          venue.wf_threshold("content-deletion", "subscriber", "1337")[0], 500)
    check("wf_threshold(sqli, unauthenticated) is 25 (Critical — the 2026-09-16 fix)",
          venue.wf_threshold("sqli", "unauthenticated")[0], 25)
    check("wf_threshold(sqli, subscriber) is 500 (High)",
          venue.wf_threshold("sqli", "subscriber")[0], 500)
    check("wf_threshold(stored-xss, unauthenticated) is 25 (Critical)",
          venue.wf_threshold("stored-xss", "unauthenticated")[0], 25)
    check("wf_threshold(rce, unauthenticated) is 25 (Critical)",
          venue.wf_threshold("rce", "unauthenticated")[0], 25)
    check("wf_threshold(authbypass-admin) is 25 (Critical, unconditional)",
          venue.wf_threshold("authbypass-admin")[0], 25)

    # ---- pick_targets --wordfence keeps the band-question hard rule (offline, argparse) -----
    print("\npick_targets --wordfence still REQUIRES a band (mVDP exception must NOT leak here)")
    p = subprocess.run([sys.executable, str(SCRIPTS / "pick_targets.py"),
                        "--count", "10", "--wordfence", "--random", "--seed", "1"],
                       capture_output=True, text=True, encoding="utf-8")
    check("--wordfence with NO band exits non-zero (band is still the user's call)", p.returncode != 0, True)
    check("--wordfence no-band error names the band question", "설치수 범위" in (p.stderr or "") or
          "install band missing" in (p.stderr or ""), True)

    print("\n" + ("WORDFENCE TESTS PASS" if not FAILS else f"FAILURES: {FAILS}"))
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
