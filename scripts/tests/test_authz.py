#!/usr/bin/env python
"""Regression for the enhanced authz.py (Tier-1 #2 missing-authZ + #3 public-nonce).

Must-detect (real / confirmed unauth broken-access-control):
  - mycred-toolkit  : nopriv mycred_gi_import_data  (no guard at all)
  - projectopia-core: nopriv pto_edit_client_contact (nonce-ONLY + wp_set_auth_cookie
                      + wp_set_password) -> was MISSED before (nonce treated as guard).
Must-not over-flag:
  - projectopia pto_client_update_details has an ownership check (die 'Cheatin')
    -> should NOT appear as a finding.
Requires the referenced plugins present under plugins/ (skips if absent).
"""
import sys
from pathlib import Path

try:
    # cp949 consoles choke on the em-dash / arrows these tests print (see CLAUDE.md).
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WS / "scripts"))
from rt import authz  # noqa: E402


def main():
    fails = skipped = 0
    mc_root = WS / "plugins" / "mycred-toolkit"
    pto_root = WS / "plugins" / "projectopia-core"

    if mc_root.exists():
        f_mc = authz.scan_tree(mc_root, "mycred-toolkit", "1.4.6")
        hit_mc = any("mycred_gi_import_data" in f.code for f in f_mc)
        print(f"  [{'PASS' if hit_mc else '*** FAIL ***'}] mycred: nopriv mycred_gi_import_data flagged ({hit_mc})")
        fails += not hit_mc
    else:
        print("  [SKIP] mycred-toolkit not on disk")
        skipped += 1

    if pto_root.exists():
        f_pto = authz.scan_tree(pto_root, "projectopia-core", "5.1.25.2")
        tko = [f for f in f_pto if "pto_edit_client_contact" in f.code]
        hit_pto = bool(tko)
        print(f"  [{'PASS' if hit_pto else '*** FAIL ***'}] projectopia: nopriv pto_edit_client_contact flagged ({hit_pto})")
        fails += not hit_pto
        if tko:
            print(f"        sev={tko[0].severity_hint}  guards={tko[0].guards}")
        over = [f for f in f_pto if "pto_client_update_details" in f.code]
        ok_neg = not over
        print(f"  [{'PASS' if ok_neg else '*** FAIL ***'}] projectopia: ownership-guarded pto_client_update_details NOT flagged ({ok_neg})")
        fails += not ok_neg
    else:
        print("  [SKIP] projectopia-core not on disk")
        skipped += 1

    print(f"\n{'ALL PASS' if not fails else str(fails)+' FAILED'}  ({skipped} skipped)")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
