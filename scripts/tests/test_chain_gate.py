#!/usr/bin/env python
"""Regression for the chaining gate in coverage_reconcile.py.

Why this file exists: the gate's whole job is to FAIL. A check that silently passes
on everything is worse than no check, because it manufactures confidence (rule 0-b).
So every case below pairs a "must pass" with a "must fail" - the negative control is
the point, not decoration.

  python scripts/tests/test_chain_gate.py
"""
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import coverage_reconcile as cr  # noqa: E402

AFTER = "2026-07-28T14:00:00+00:00"    # after the cutover (13:00)
BEFORE = "2026-07-28T02:11:28+00:00"   # before it - a round that was already closed


def entry(confirmed_at, *, escalation=None, methods=(), status="Confirmed"):
    e = {
        "id": "test", "target": "t", "version": "1.0", "status": status,
        "history": [{"at": confirmed_at, "engine": "manual", "verdict": "confirmed"}],
        "verification": [{"method": m, "result": "x"} for m in methods],
    }
    if escalation is not None:
        e["dynamic"] = {"escalation_attempted": escalation}
    return e


CASES = [
    # (name, entry, expect_blocked, expect_grandfathered)
    ("no record at all, after cutover -> BLOCKS",
     entry(AFTER), True, 0),

    ("dynamic.escalation_attempted written -> passes",
     entry(AFTER, escalation="walked the id space, nothing beyond I:H"), False, 0),

    ('"did not move" is a valid conclusion -> passes',
     entry(AFTER, escalation="tried the sibling handler and a second stage; neither worked, score unchanged"),
     False, 0),

    ("empty/whitespace escalation string is NOT a record -> BLOCKS",
     entry(AFTER, escalation="   "), True, 0),

    ("verification method mentioning escalation -> passes",
     entry(AFTER, methods=("engine1_escalation_reach",)), False, 0),

    ("verification method mentioning chain -> passes",
     entry(AFTER, methods=("engine1_escalation_chain",)), False, 0),

    ("unrelated verification methods only -> BLOCKS",
     entry(AFTER, methods=("manual_code_review", "engine3_dynamic_lowpriv_probe")), True, 0),

    ("no record but confirmed BEFORE the cutover -> grandfathered, does not block",
     entry(BEFORE), False, 1),

    # The reason the cutover moved: a collaborator's round that was already closed and
    # pushed must not turn red just because a new rule landed afterwards.
    ("Z-suffixed timestamp before the cutover is also grandfathered (no 'Z' vs '+00:00' skew)",
     entry("2026-07-28T02:11:28Z"), False, 1),
]


def main():
    fails = []
    for name, e, expect_blocked, expect_gf in CASES:
        todo, gf = cr._chain_gate([e])
        blocked = len(todo) == 1
        ok = (blocked == expect_blocked) and (gf == expect_gf)
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
        if not ok:
            fails.append(f"{name}: blocked={blocked} (want {expect_blocked}), "
                         f"grandfathered={gf} (want {expect_gf})")

    # Non-confirmed records must never reach the gate; reconcile() only feeds it
    # Confirmed ones, so assert the contract holds for a mixed batch.
    todo, gf = cr._chain_gate([entry(AFTER), entry(AFTER, escalation="done"), entry(BEFORE)])
    if len(todo) != 1 or gf != 1:
        fails.append(f"mixed batch: todo={len(todo)} (want 1), grandfathered={gf} (want 1)")
        print("  [FAIL] mixed batch accounting")
    else:
        print("  [PASS] mixed batch accounting")

    print()
    if fails:
        print(f"chain gate: {len(fails)} FAILURE(S)")
        for f in fails:
            print("   -", f)
        return 1
    print(f"chain gate: all {len(CASES) + 1} cases passed "
          f"(including {sum(1 for c in CASES if c[2])} that MUST block)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
