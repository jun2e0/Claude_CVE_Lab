"""Regression for scripts/venue.py — the venue decision, computed instead of recalled.

Every case below is either a real venue call this project got WRONG, or the negative control that
stops the fix from over-correcting. The two headline cases are the errors from 2026-08-04/05:

  wp-nested-pages          claimed Wordfence in scope because `editor` appears in the submission
                           form's Authentication Level dropdown. The scope document excludes
                           Administrator/Editor/Shop Manager BY NAME as PR:H.
  wp-remote-users-sync     claimed Wordfence in scope because Arbitrary Content Deletion is on the
                           in-scope list. True, and irrelevant at 6,000 installs: that type sits in
                           neither the >=25 nor the >=500 tier, so it needed >=50,000.

Install counts are passed with --installs so the suite never depends on the network or on a
vendor's current numbers.

Run:  python scripts/tests/test_venue.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import venue  # noqa: E402

fails = 0


def check(name, slug, vtype, priv, cvss, installs, want_ps, want_wf, met=(), zero_day=False,
          mvdp_in=False, want_mvdp=None, vector="", precondition="none"):
    global fails
    res = venue.decide(slug, vtype, priv, cvss, installs, set(met), zero_day, mvdp_in, vector,
                       precondition)
    ps = res["patchstack"][0]
    wf = res["wordfence"][0]
    mv = res["patchstack_mvdp"][0]
    ok = (ps == want_ps and wf == want_wf and (want_mvdp is None or mv == want_mvdp))
    print("%s  %s" % ("PASS" if ok else "FAIL", name))
    if not ok:
        print(f"        want Patchstack={want_ps} Wordfence={want_wf} mVDP={want_mvdp}; "
              f"got {ps} / {wf} / {mv}")
        for r in res["patchstack"][1]:
            print(f"        PS: {r.splitlines()[0]}")
        for r in res["wordfence"][1]:
            print(f"        WF: {r.splitlines()[0]}")
    fails += 0 if ok else 1


print("--- the two real errors this tool exists to prevent ---")
check("wp-nested-pages: Editor is PR:H, excluded by name at BOTH venues",
      "wp-nested-pages", "settings-change", "editor", 4.9, 90_000, "OUT", "OUT")
check("wp-remote-users-sync: type is in scope at Wordfence but 6,000 installs is not",
      "wp-remote-users-sync", "content-deletion", "subscriber", 4.3, 6_000, "OUT", "OUT")

print("\n--- install thresholds are per TYPE, which is the gate that got skipped ---")
check("RCE at 30 installs clears Wordfence (High Threat tier is >=25)",
      "x", "rce", "unauthenticated", 9.8, 30, "OUT", "IN")          # PS: <100 always out
check("SQLi at 600 installs clears Wordfence (Common and Dangerous is >=500)",
      "x", "sqli", "unauthenticated", 9.8, 600, "IN", "IN")          # PS: 100-999 needs 8.5+, ok
check("SQLi at 600 installs with CVSS 6.0 fails Patchstack (needs 8.5+ below 1,000)",
      "x", "sqli", "unauthenticated", 6.0, 600, "OUT", "IN")
check("NEGATIVE: 90 installs is out of Patchstack no matter how severe",
      "x", "rce", "unauthenticated", 10.0, 90, "OUT", "IN")
check("stored XSS at 400 installs misses even the >=500 tier",
      "x", "stored-xss", "unauthenticated", 6.1, 400, "OUT", "OUT")

print("\n--- privilege gates ---")
check("contributor is mid-level at Wordfence and above Subscriber at Patchstack",
      "x", "sqli", "contributor", 8.8, 200_000, "OUT", "OUT")
check("customer is in scope at Patchstack",
      "x", "sqli", "customer", 8.8, 200_000, "IN", "IN")
check("shop_manager is PR:H at Wordfence",
      "x", "sqli", "shop_manager", 8.8, 200_000, "OUT", "OUT")

print("\n--- conditions must be asserted, never assumed (Patchstack bans bad AI assumptions) ---")
check("BAC without the sensitive-object condition verified is CONDITIONAL, not IN",
      "x", "bac", "subscriber", 7.5, 200_000, "CONDITIONAL", "IN")
check("BAC becomes IN only once the condition is asserted with --met",
      "x", "bac", "subscriber", 7.5, 200_000, "IN", "IN", met=["sensitive-object"])
check("file upload without path+extension control is CONDITIONAL",
      "x", "file-upload", "unauthenticated", 9.1, 200_000, "CONDITIONAL", "IN")

print("\n--- SSRF: OUT of the standard program; zero-day or mVDP only (user, 2026-08-20b) ---")
check("plain SSRF is OUT of the standard Bug Bounty Program (Wordfence excludes SSRF too)",
      "x", "ssrf", "unauthenticated", 7.2, 200_000, "OUT", "OUT")
check("blind SSRF likewise OUT of the standard program",
      "x", "blind-ssrf", "unauthenticated", 7.2, 200_000, "OUT", "OUT")
check("concrete impact alone does NOT buy the standard program (superseded 2026-08-20b)",
      "x", "ssrf", "unauthenticated", 7.2, 200_000, "OUT", "OUT", met=("concrete-impact",))
check("SSRF via the zero-day path is CONDITIONAL (needs full site compromise per guideline 22.4)",
      "x", "ssrf", "unauthenticated", 7.2, 200_000, "CONDITIONAL", "OUT", zero_day=True)

print("\n--- mVDP-only and expected-functionality categories route to WPScan ---")
check("payment bypass is mVDP-only at Patchstack and business-logic at Wordfence",
      "x", "payment-bypass", "unauthenticated", 7.5, 200_000, "OUT", "OUT")
check("price manipulation likewise",
      "x", "price-manipulation", "unauthenticated", 7.5, 200_000, "OUT", "OUT")
check("re-ordering data is expected functionality",
      "x", "reorder", "unauthenticated", 5.3, 200_000, "OUT", "IN")

print("\n--- Wordfence CVSS floor ---")
check("CVSS 3.9 is a Wordfence common false positive unless leveraged higher",
      "x", "sqli", "unauthenticated", 3.9, 200_000, "IN", "CONDITIONAL")

print("\n--- Patchstack mVDP scope (2026-08-21): registered software opens an mVDP route ---")
check("in-scope + contributor stored-XSS: standard OUT but mVDP IN",
      "x", "stored-xss", "contributor", 6.4, 4_000, "OUT", "OUT", mvdp_in=True, want_mvdp="IN")
check("in-scope + SSRF WITHOUT impact proof: blind -> mVDP CONDITIONAL (2026-09-04 e2pdf reject)",
      "x", "ssrf", "unauthenticated", 7.2, 200_000, "OUT", "OUT", mvdp_in=True, want_mvdp="CONDITIONAL")
check("in-scope + SSRF WITH --met ssrf_impact (non-blind/chained): mVDP IN",
      "x", "ssrf", "unauthenticated", 7.2, 200_000, "OUT", "OUT",
      met=["ssrf_impact"], mvdp_in=True, want_mvdp="IN")
check("in-scope + blind-ssrf: mVDP CONDITIONAL (response never reaches attacker)",
      "x", "blind-ssrf", "unauthenticated", 7.2, 200_000, "OUT", "OUT",
      mvdp_in=True, want_mvdp="CONDITIONAL")
check("in-scope + open-redirect: no measurable impact -> mVDP OUT too",
      "x", "open-redirect", "unauthenticated", 4.3, 200_000, "OUT", "OUT", mvdp_in=True, want_mvdp="OUT")
check("NOT in scope + contributor stored-XSS: no mVDP route at all (N/A)",
      "x", "stored-xss", "contributor", 6.4, 4_000, "OUT", "OUT", mvdp_in=False, want_mvdp="N/A")

print("\n--- mVDP does NOT waive file-operation arbitrariness (2026-08-28: rootblox false-IN bug) ---")
# rootblox 1.0.6: mVDP-registered, unauth LFI, but '.php' is force-appended -> extension NOT controlled.
# The old mVDP branch returned IN without re-checking the accepted-type condition; it must be CONDITIONAL.
check("rootblox-type: mVDP + LFI without path+extension control is CONDITIONAL, not IN",
      "rootblox", "lfi", "unauthenticated", 8.1, 100, "OUT", "OUT",
      mvdp_in=True, want_mvdp="CONDITIONAL")
# creatorlms 1.2.16: mVDP-registered, contributor arbitrary file read (file_get_contents, no suffix
# appended) -> path AND extension both controlled. Standard OUT (contributor), but mVDP genuinely IN
# once the condition is asserted.
check("creatorlms-type: mVDP + LFI WITH path+extension control (--met) is IN",
      "creatorlms", "lfi", "contributor", 8.8, 100, "OUT", "OUT",
      met=["path-and-extension"], mvdp_in=True, want_mvdp="IN")
check("creatorlms-type: same finding WITHOUT the --met assertion is CONDITIONAL",
      "creatorlms", "lfi", "contributor", 8.8, 100, "OUT", "OUT",
      mvdp_in=True, want_mvdp="CONDITIONAL")
check("NEGATIVE: mVDP + file-download WITH the condition met stays IN (gate doesn't over-correct)",
      "x", "file-download", "unauthenticated", 7.5, 4_000, "IN", "OUT",
      met=["path-and-extension"], mvdp_in=True, want_mvdp="IN")

print("\n--- admin-config precondition gate (2026-09-04: e2pdf reachable only after admin binds a field) ---")
# A finding that only triggers after an administrator has set up a non-default configuration is not
# attacker-reachable on default settings -> every otherwise-IN venue drops to CONDITIONAL.
check("SQLi that is otherwise IN drops to CONDITIONAL when it needs admin-config to reach",
      "x", "sqli", "unauthenticated", 8.2, 200_000, "CONDITIONAL", "CONDITIONAL",
      precondition="admin-config")
check("NEGATIVE: same SQLi with precondition=none is unaffected (default reachable)",
      "x", "sqli", "unauthenticated", 8.2, 200_000, "IN", "IN", precondition="none")
check("admin-config also downgrades an mVDP-IN finding",
      "x", "stored-xss", "contributor", 6.4, 4_000, "OUT", "OUT",
      mvdp_in=True, want_mvdp="CONDITIONAL", precondition="admin-config")

print("\n--- nonce-gated precondition gate (2026-09-09: sunshine-photo-cart 'Step 2 not a valid step') ---")
# A low-priv claim whose reachability depends on a nonce the role can't actually obtain is not
# reachable -> every otherwise-IN venue drops to CONDITIONAL until the emission point is proven (§G-11).
check("subscriber SQLi that is otherwise IN drops to CONDITIONAL under nonce-gated",
      "x", "sqli", "subscriber", 8.8, 1_000, "CONDITIONAL", "CONDITIONAL",
      vector="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", precondition="nonce-gated")
check("NEGATIVE: same subscriber SQLi with precondition=none is unaffected (reachability proven)",
      "x", "sqli", "subscriber", 8.8, 1_000, "IN", "IN",
      vector="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", precondition="none")
check("nonce-gated also downgrades an mVDP-IN finding",
      "x", "stored-xss", "contributor", 6.4, 4_000, "OUT", "OUT",
      mvdp_in=True, want_mvdp="CONDITIONAL", precondition="nonce-gated")

print("\n--- AC:H is an outright Patchstack reject, checkable only from --vector ---")
check("AC:H sinks an otherwise-in SQLi at Patchstack (standard AND mVDP)",
      "x", "sqli", "unauthenticated", 7.5, 200_000, "OUT", "IN",
      mvdp_in=True, want_mvdp="OUT", vector="AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H")
check("NEGATIVE: same SQLi with AC:L is unaffected (vector present, AC not High)",
      "x", "sqli", "unauthenticated", 8.8, 200_000, "IN", "IN",
      vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

print("\n--- Patchstack minor-impact floor: all-Low CIA (no High) is CONDITIONAL, only via --vector ---")
# Scope doc "Severity & scoring thresholds": unauth one-Low (5.3), subscriber+ two-Low (5.4) /
# three-Low (6.3) are minor/insignificant -> rejected. Kept CONDITIONAL (soft), cleared with --met.
check("unauth all-Low impact (C:L/I:N/A:N ~5.3) is a minor-impact CONDITIONAL at Patchstack",
      "x", "sqli", "unauthenticated", 5.3, 200_000, "CONDITIONAL", "IN",
      vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
check("--met cia_impact clears the minor-impact floor once real impact is shown",
      "x", "sqli", "unauthenticated", 5.3, 200_000, "IN", "IN",
      met=["cia_impact"], vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
check("subscriber three-Low (C:L/I:L/A:L ~6.3) is likewise minor-impact CONDITIONAL",
      "x", "sqli", "subscriber", 6.3, 200_000, "CONDITIONAL", "IN",
      vector="AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L")
check("NEGATIVE: one CIA at High (C:H/I:N/A:N) is NOT minor -> unaffected",
      "x", "sqli", "unauthenticated", 7.5, 200_000, "IN", "IN",
      vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
check("NEGATIVE: no --vector means the floor can't be judged -> unchanged (IN)",
      "x", "sqli", "unauthenticated", 5.3, 200_000, "IN", "IN")

total = 44
print("\n%d/%d cases pass" % (total - fails, total))
sys.exit(1 if fails else 0)
