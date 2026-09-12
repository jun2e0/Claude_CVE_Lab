#!/usr/bin/env python
"""Run every rt regression suite and report a combined pass/fail.

  python scripts/tests/run_all.py

Offline suites (dataflow, bac, versiondiff) always run. The ground-truth suites
(precision, authz) self-skip cases whose plugins are not under plugins/.
"""
import subprocess
import sys
from pathlib import Path

try:
    # cp949 consoles choke on the em-dash / arrows these tests print (see CLAUDE.md).
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

HERE = Path(__file__).resolve().parent
SUITES = ["test_dataflow", "test_bac", "test_versiondiff", "test_precision", "test_authz",
          "test_triage", "test_kb", "test_kb_cache", "test_cvecheck", "test_chain_gate",
          "test_band_scan", "test_agent_file_quarantine", "test_axes", "test_axes_walk",
          "test_roundfiles", "test_guard_sweep_blindspots", "test_docs", "test_venue",
          "test_precision_fps", "test_freshness", "test_theme_fallback", "test_mvdp",
          "test_wordfence"]


def main() -> int:
    rc_total = 0
    for name in SUITES:
        print(f"\n=== {name} " + "=" * (40 - len(name)))
        proc = subprocess.run([sys.executable, str(HERE / f"{name}.py")],
                              env={**__import__("os").environ, "PYTHONUTF8": "1"})
        rc_total |= (proc.returncode != 0)
    print("\n" + "=" * 46)
    print("OVERALL:", "ALL SUITES PASS" if rc_total == 0 else "SOME SUITES FAILED")
    return 1 if rc_total else 0


if __name__ == "__main__":
    raise SystemExit(main())
