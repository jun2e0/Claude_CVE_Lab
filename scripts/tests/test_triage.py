#!/usr/bin/env python
"""Regression for triage.py — attack-surface scoring + 3-tier bucketing.

Offline: uses lightweight stand-ins (only .verdict/.vuln_class/.rationale are read
by surface()). Checks:
  - per-class weights (confirmed 8.0, authz 3.0, high-risk 3.0, dataflow-solo 2.5,
    xss 0.75, other 0.5)
  - unauth bonuses (2026-07-27 directive): unauth +2.5, and +1.5 more when the
    class is one of SSRF/XSS/SQLi/RCE/upload
  - false positives contribute nothing
  - 2026-08-11 directive (Type A vs Type B BAC): a login-gated (`entry=authed`) low-impact BAC is
    DEPRIORITISED below the VDP injection classes; an unauth / unknown-boundary / sensitive-reaching
    BAC keeps its full authz weight and still outranks injection
  - rank-based buckets (~k1 / ~k2 / rest)
  - zero-surface plugins are ALWAYS Tier 3 (floor), even under quota
"""
import sys
from pathlib import Path
from types import SimpleNamespace as F

try:
    # cp949 consoles choke on the em-dash / arrows these tests print (see CLAUDE.md).
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WS / "scripts"))
from rt import triage  # noqa: E402


def vf(verdict, vuln_class="xss", unauth=False, entry=None):
    # precision.py tags the resolved entry point into `rationale`; triage reads it.
    # entry defaults to "authed" (login-gated) unless unauth=True. Pass entry="unknown"
    # to model a boundary the tagger could not resolve (Type B: keeps full authz weight).
    if entry is None:
        entry = "unauth" if unauth else "authed"
    return F(verdict=verdict, vuln_class=vuln_class, rationale=f"entry={entry}")


def approx(a, b):
    return abs(a - b) < 1e-6


def main():
    fails = 0

    def check(name, cond):
        nonlocal fails
        print(f"  [{'PASS' if cond else '*** FAIL ***'}] {name}")
        fails += not cond

    # 1. per-class weights
    # 2026-08-11: a login-gated (entry=authed) plain BAC is Type A -> deprioritised weight 1.0,
    # + 0.75 VDP tie-breaker (BAC is accepted-with-a-qualifier at both venues) = 1.75.
    check("Type A authed BAC -> 1.75", approx(triage.surface([vf("authz_review", "broken_access_control")])[0], 1.75))
    # A boundary the tagger could NOT resolve is deliberately NOT sunk -> keeps full 3.0 + 0.75.
    check("unknown-boundary BAC keeps full weight -> 3.75",
          approx(triage.surface([vf("authz_review", "broken_access_control", entry="unknown")])[0], 3.75))
    # base weights are probed with `ssrf`: high-risk but NOT one of the three
    # unconditionally VDP-eligible classes, so the _B_VDP nudge stays out of the way.
    check("dataflow-solo -> 2.5", approx(triage.surface([vf("likely_true_positive_dataflow", "ssrf")])[0], 2.5))
    check("high-risk sink -> 3.0", approx(triage.surface([vf("likely_true_positive", "ssrf")])[0], 3.0))
    check("xss -> 0.75", approx(triage.surface([vf("needs_review", "xss")])[0], 0.75))
    check("other -> 0.5", approx(triage.surface([vf("needs_review", "open_redirect")])[0], 0.5))
    check("confirmed -> 8.0", approx(triage.surface([vf("confirmed", "ssrf")])[0], 8.0))
    check("false-positive ignored -> 0", approx(triage.surface([vf("likely_false_positive", "sqli")])[0], 0.0))

    # 2. 2026-08-11 directive: Type A (login-gated, plain) BAC is DEPRIORITISED below the VDP
    #    injection classes so its read-budget goes to them; Type B (unauth / unknown boundary /
    #    sensitive-reaching) BAC keeps full weight. engine4 still counts Type A (weight > 0).
    authed_bac  = triage.surface([vf("authz_review", "broken_access_control")])[0]                    # 1.75
    unknown_bac = triage.surface([vf("authz_review", "broken_access_control", entry="unknown")])[0]   # 3.75
    unauth_bac0 = triage.surface([vf("authz_review", "broken_access_control", unauth=True)])[0]        # 6.25
    a_sqli      = triage.surface([vf("likely_true_positive", "sqli")])[0]                             # 4.0
    a_ssrf      = triage.surface([vf("likely_true_positive", "ssrf")])[0]                             # 3.0
    check("engine4 still counts Type A BAC (weight > 0)", authed_bac > 0)
    check("Type A authed BAC ranks below a VDP injection candidate",
          authed_bac < a_sqli and authed_bac < a_ssrf)
    check("Type B (unauth) BAC still outranks injection", unauth_bac0 > a_sqli)
    check("Type B (unknown boundary) BAC is not sunk", unknown_bac > authed_bac)
    check("an authed BAC that reaches a named-impact class is NOT deprioritised",
          triage.surface([vf("authz_review", "options_write")])[0] > authed_bac)

    # 2b. 2026-07-27 directive: unauthenticated high-impact injection floats up.
    unauth_sqli = triage.surface([vf("likely_true_positive", "sqli", unauth=True)])[0]
    authed_sqli = triage.surface([vf("likely_true_positive", "sqli")])[0]
    unauth_xss = triage.surface([vf("needs_review", "xss", unauth=True)])[0]
    unauth_redir = triage.surface([vf("needs_review", "open_redirect", unauth=True)])[0]
    check("unauth SQLi -> 8.0 (3.0 high + 2.5 unauth + 1.5 critical + 1.0 vdp)",
          approx(unauth_sqli, 8.0))
    check("unauth SQLi outranks a lone authed BAC", unauth_sqli > authed_bac)
    check("unauth XSS outranks a lone authed BAC", unauth_xss > authed_bac)
    check("critical bonus only for the five classes",
          approx(unauth_redir, 0.5 + 2.5) and unauth_sqli - authed_sqli > unauth_redir - 0.5)
    check("confirmed still outranks the same-class candidate",
          triage.surface([vf("confirmed", "sqli")])[0] > unauth_sqli)

    # 2c. 2026-07-27 clarification: the VDP nudge is a TIE-BREAKER, not a filter.
    # Only the three unconditionally-eligible classes get it; every other accepted
    # type carries a qualifier automation cannot evaluate.
    authed_poi = triage.surface([vf("likely_true_positive", "deserialize")])[0]
    authed_upload = triage.surface([vf("likely_true_positive", "file_upload")])[0]
    check("SQLi/RCE/POI get the VDP nudge", approx(authed_sqli, 3.0 + 1.0)
          and approx(authed_poi, 3.0 + 1.0))
    # Upload/deletion ARE accepted types, but their acceptance depends on "full control over
    # path AND extension", which a scanner cannot evaluate - so they get the 0.75 tie-breaker,
    # never the 3.0 High Threat bonus. Otherwise every plugin with a media feature would
    # out-rank a real auth bypass (2026-07-30).
    check("qualifier-bearing classes get the tie-breaker, not the promotion",
          approx(authed_upload, 3.0 + 0.75)
          and authed_upload < triage.surface([vf("likely_true_positive", "auth_bypass")])[0])
    # order/attachment BAC work must keep its weight - it still goes to WPScan.
    unauth_bac = triage.surface([vf("authz_review", "bac", unauth=True)])[0]
    check("VDP nudge cannot outrank a real unauth BAC", authed_sqli < unauth_bac)

    # 2b. VDP-accepted classes (user-supplied canonical lists, 2026-07-30).
    #     The point of adding them is the REVIEW ORDER, so what is pinned here is ordering,
    #     not absolute scores.
    unauth_privesc = triage.surface([vf("likely_true_positive", "privilege_escalation", unauth=True)])[0]
    unauth_authbypass = triage.surface([vf("likely_true_positive", "auth_bypass", unauth=True)])[0]
    unauth_options = triage.surface([vf("likely_true_positive", "options_write", unauth=True)])[0]
    unauth_filedel = triage.surface([vf("likely_true_positive", "file_delete", unauth=True)])[0]
    unauth_sqli_1 = triage.surface([vf("likely_true_positive", "sqli", unauth=True)])[0]
    unauth_bac_1 = triage.surface([vf("authz_review", "broken_access_control", unauth=True)])[0]
    xss_noise_10 = triage.surface([vf("likely_true_positive", "xss") for _ in range(10)])[0]

    check("unauth privilege escalation outranks a lone unauth BAC", unauth_privesc > unauth_bac_1)
    check("unauth auth bypass outranks a lone unauth SQLi", unauth_authbypass > unauth_sqli_1)
    check("Wordfence High Threat classes rank together",
          unauth_privesc == unauth_authbypass == unauth_options)
    check("condition-bearing file deletion ranks below them", unauth_filedel < unauth_privesc)
    check("one arbitrary options update outranks ten echo-noise XSS",
          unauth_options > xss_noise_10)
    check("an authenticated options write still scores, just lower",
          0 < triage.surface([vf("likely_true_positive", "options_write")])[0] < unauth_options)
    check("content deletion is accepted but not High Threat",
          triage.surface([vf("likely_true_positive", "content_delete", unauth=True)])[0]
          < unauth_privesc)

    # 3 + 4. tier bucketing with floor (k1=2, k2=3). Scores use the 2026-08-11 weights, so the
    #    Type B unauth BAC ("c", 6.25) lands in a read tier ABOVE the Type A authed BAC ("e", 1.75).
    surfaces = [
        ("a", [vf("confirmed", "sqli")]),                                                # 9.0
        ("b", [vf("likely_true_positive", "ssrf"), vf("likely_true_positive", "lfi")]),  # 6.75
        ("c", [vf("authz_review", "broken_access_control", unauth=True)]),                # 6.25 Type B
        ("d", [vf("likely_true_positive_dataflow", "sqli")]),                            # 3.5
        ("e", [vf("authz_review", "broken_access_control")]),                            # 1.75 Type A
        ("f", [vf("needs_review", "xss")]),                                              # 0.75
        ("g", []),                                                                       # 0
        ("h", [vf("likely_false_positive", "sqli")]),                                    # 0
        ("i", []),                                                                       # 0
    ]
    results = [{"slug": s, "version": "1", "vfs": v} for s, v in surfaces]
    ranked = triage.assign_tiers(results, k1=2, k2=3)
    tier = {r["slug"]: r["tier"] for r in ranked}
    order = [r["slug"] for r in ranked]
    check("top-2 surface -> Tier 1", tier["a"] == 1 and tier["b"] == 1)
    check("next-3 surface -> Tier 2", {tier["c"], tier["d"], tier["e"]} == {2})
    check("Type B unauth BAC outranks Type A authed BAC", order.index("c") < order.index("e"))
    check("leftover surface>0 -> outside the read buckets", tier["f"] == 3)
    check("zero-surface never promoted to fill a quota",
          tier["g"] == 3 and tier["h"] == 3 and tier["i"] == 3)
    n1 = sum(1 for t in tier.values() if t == 1)
    n2 = sum(1 for t in tier.values() if t == 2)
    check("bucket counts k1=2, k2=3", n1 == 2 and n2 == 3)

    # 5. review plan: a candidate-bearing leftover must read as NOT COVERED, and a
    #    zero-surface plugin must NOT be mislabelled that way (it has nothing to read,
    #    but guard_sweep still owns it).
    plan = "\n".join(triage.review_plan_md(ranked))
    check("plan lists the two read tiers", all(f"Tier {t}" in plan for t in (1, 2)))
    # the invariant is that nothing is PRESENTED as a covered third tier; the retirement
    # note itself is allowed to say the words "recon only" while explaining what went away
    check("no plugin is filed under a 'Tier 3' bucket header", "**Tier 3" not in plan)
    over_block = plan.split("NOT COVERED")[1] if "NOT COVERED" in plan else ""
    check("over-budget candidate plugin is named as UNREAD",
          "UNREAD" in plan and "`f`" in over_block)
    check("zero-surface plugins are NOT called uncovered",
          "`g`" not in over_block and "`i`" not in over_block)
    check("zero-surface plugins still get the sweep-only section",
          "Entry-point sweep only" in plan and "`g`" in plan and "`i`" in plan)

    # 6. tier 3 retired: with room for every candidate there is no NOT COVERED section
    covered = triage.assign_tiers([{"slug": s, "version": "1", "vfs": v}
                                   for s, v in surfaces], k1=8, k2=12)
    plan2 = "\n".join(triage.review_plan_md(covered))
    check("buckets cover every candidate -> no NOT COVERED section",
          "NOT COVERED" not in plan2)
    check("defaults are the retired-T3 buckets (8 + 12)",
          (triage.DEFAULT_K1, triage.DEFAULT_K2) == (8, 12))

    print(f"\n{'ALL PASS' if not fails else str(fails)+' FAILED'}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
