#!/usr/bin/env python
"""Regression for triage.py — attack-surface scoring + 3-tier bucketing.

Offline: uses lightweight stand-ins (only .verdict/.vuln_class/.rationale are read
by surface()). Checks:
  - per-class weights (confirmed 8.0, authz 3.0, high-risk 3.0, dataflow-solo 2.5,
    xss 0.75, other 0.5)
  - unauth bonuses (2026-07-27 directive): unauth +2.5, and +1.5 more when the
    class is one of SSRF/XSS/SQLi/RCE/upload
  - false positives contribute nothing
  - a lone BAC (authz) outscores several XSS -> not buried in a low tier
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


def vf(verdict, vuln_class="xss", unauth=False):
    # precision.py tags the resolved entry point into `rationale`; triage reads it.
    return F(verdict=verdict, vuln_class=vuln_class,
             rationale="entry=unauth" if unauth else "entry=authed")


def approx(a, b):
    return abs(a - b) < 1e-6


def main():
    fails = 0

    def check(name, cond):
        nonlocal fails
        print(f"  [{'PASS' if cond else '*** FAIL ***'}] {name}")
        fails += not cond

    # 1. per-class weights
    check("authz_review -> 3.0", approx(triage.surface([vf("authz_review", "broken_access_control")])[0], 3.0))
    # base weights are probed with `ssrf`: high-risk but NOT one of the three
    # unconditionally VDP-eligible classes, so the _B_VDP nudge stays out of the way.
    check("dataflow-solo -> 2.5", approx(triage.surface([vf("likely_true_positive_dataflow", "ssrf")])[0], 2.5))
    check("high-risk sink -> 3.0", approx(triage.surface([vf("likely_true_positive", "ssrf")])[0], 3.0))
    check("xss -> 0.75", approx(triage.surface([vf("needs_review", "xss")])[0], 0.75))
    check("other -> 0.5", approx(triage.surface([vf("needs_review", "open_redirect")])[0], 0.5))
    check("confirmed -> 8.0", approx(triage.surface([vf("confirmed", "ssrf")])[0], 8.0))
    check("false-positive ignored -> 0", approx(triage.surface([vf("likely_false_positive", "sqli")])[0], 0.0))

    # 2. a lone BAC (3.0) outscores 3 XSS (2.25) -> not buried
    lone_bac = triage.surface([vf("authz_review", "bac")])[0]
    three_xss = triage.surface([vf("needs_review", "xss")] * 3)[0]
    check("lone BAC outscores 3 XSS", lone_bac > three_xss)

    # 2b. 2026-07-27 directive: unauthenticated high-impact injection floats up.
    unauth_sqli = triage.surface([vf("likely_true_positive", "sqli", unauth=True)])[0]
    authed_sqli = triage.surface([vf("likely_true_positive", "sqli")])[0]
    unauth_xss = triage.surface([vf("needs_review", "xss", unauth=True)])[0]
    unauth_redir = triage.surface([vf("needs_review", "open_redirect", unauth=True)])[0]
    check("unauth SQLi -> 8.0 (3.0 high + 2.5 unauth + 1.5 critical + 1.0 vdp)",
          approx(unauth_sqli, 8.0))
    check("unauth SQLi outranks a lone authed BAC", unauth_sqli > lone_bac)
    check("unauth XSS outranks a lone authed BAC", unauth_xss > lone_bac)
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
    check("qualifier-bearing classes do NOT get it", approx(authed_upload, 3.0))
    # order/attachment BAC work must keep its weight - it still goes to WPScan.
    unauth_bac = triage.surface([vf("authz_review", "bac", unauth=True)])[0]
    check("VDP nudge cannot outrank a real unauth BAC", authed_sqli < unauth_bac)

    # 3 + 4. tier bucketing with floor (k1=2, k2=3)
    surfaces = [
        ("a", [vf("confirmed", "sqli")]),                                       # 8.0
        ("b", [vf("authz_review", "bac"), vf("authz_review", "bac")]),          # 6.0
        ("c", [vf("likely_true_positive", "ssrf"), vf("likely_true_positive", "lfi")]),  # 6.0
        ("d", [vf("authz_review", "bac")]),                                     # 3.0
        ("e", [vf("likely_true_positive_dataflow", "sqli")]),                   # 2.5
        ("f", [vf("needs_review", "xss")]),                                     # 0.75
        ("g", []),                                                              # 0
        ("h", [vf("likely_false_positive", "sqli")]),                           # 0
        ("i", []),                                                              # 0
    ]
    results = [{"slug": s, "version": "1", "vfs": v} for s, v in surfaces]
    ranked = triage.assign_tiers(results, k1=2, k2=3)
    tier = {r["slug"]: r["tier"] for r in ranked}
    check("top-2 surface -> Tier 1", tier["a"] == 1 and tier["b"] == 1)
    check("next-3 surface -> Tier 2", {tier["c"], tier["d"], tier["e"]} == {2})
    check("leftover surface>0 -> Tier 3", tier["f"] == 3)
    check("zero-surface always Tier 3 (floor)", tier["g"] == 3 and tier["h"] == 3 and tier["i"] == 3)
    n1 = sum(1 for t in tier.values() if t == 1)
    n2 = sum(1 for t in tier.values() if t == 2)
    check("bucket counts k1=2, k2=3", n1 == 2 and n2 == 3)

    # 5. review plan renders and groups all tiers
    plan = "\n".join(triage.review_plan_md(ranked))
    check("review plan lists all 3 tiers", all(f"Tier {t}" in plan for t in (1, 2, 3)))

    print(f"\n{'ALL PASS' if not fails else str(fails)+' FAILED'}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
