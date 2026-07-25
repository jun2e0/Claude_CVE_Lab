#!/usr/bin/env python
"""Regression for triage.py — attack-surface scoring + 3-tier bucketing.

Offline: uses lightweight stand-ins (only .verdict + .vuln_class are read by
surface()). Checks:
  - per-class weights (confirmed 6.0, authz 3.0, dataflow-solo 2.5, high-risk 2.0, other 0.5)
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


def vf(verdict, vuln_class="xss"):
    return F(verdict=verdict, vuln_class=vuln_class)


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
    check("dataflow-solo -> 2.5", approx(triage.surface([vf("likely_true_positive_dataflow", "sqli")])[0], 2.5))
    check("high-risk sink -> 2.0", approx(triage.surface([vf("likely_true_positive", "sqli")])[0], 2.0))
    check("other -> 0.5", approx(triage.surface([vf("needs_review", "xss")])[0], 0.5))
    check("confirmed -> 6.0", approx(triage.surface([vf("confirmed", "sqli")])[0], 6.0))
    check("false-positive ignored -> 0", approx(triage.surface([vf("likely_false_positive", "sqli")])[0], 0.0))

    # 2. a lone BAC (3.0) outscores 3 XSS (1.5) -> not buried
    lone_bac = triage.surface([vf("authz_review", "bac")])[0]
    three_xss = triage.surface([vf("needs_review", "xss")] * 3)[0]
    check("lone BAC outscores 3 XSS", lone_bac > three_xss)

    # 3 + 4. tier bucketing with floor (k1=2, k2=3)
    surfaces = [
        ("a", [vf("confirmed", "sqli")]),                                       # 6.0
        ("b", [vf("authz_review", "bac"), vf("authz_review", "bac")]),          # 6.0
        ("c", [vf("likely_true_positive", "ssrf"), vf("likely_true_positive", "lfi")]),  # 4.0
        ("d", [vf("authz_review", "bac")]),                                     # 3.0
        ("e", [vf("likely_true_positive_dataflow", "sqli")]),                   # 2.5
        ("f", [vf("needs_review", "xss")]),                                     # 0.5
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
