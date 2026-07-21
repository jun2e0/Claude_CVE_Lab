#!/usr/bin/env python
"""Engine 5 (Tier 3): n-day discovery by diffing a plugin's latest release
against its previous release to surface SILENT security fixes.

A maintainer who quietly adds an authorization check or a sanitizer (changelog:
"minor fixes") leaves every prior version — still live on many sites — exploitable.
This diff points manual review + the dynamic verifier at the exact function and
the exact version to reproduce against.

Usage:
  python scripts/version_diff.py wordpress-seo
  python scripts/version_diff.py some-plugin --prev 1.4.5
  python scripts/version_diff.py some-plugin --category missing_authz
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
except Exception:
    pass

from rt import config, wporg, versiondiff  # noqa: E402

_ICON = {"missing_authz": "🔑", "injection": "💉", "removed_sink": "🧹"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("slug")
    ap.add_argument("--prev", help="explicit previous version (default: auto-pick N-1)")
    ap.add_argument("--category", help="filter: missing_authz | injection | removed_sink")
    ap.add_argument("--limit", type=int, default=40, help="max findings to print")
    args = ap.parse_args()

    root = config.PLUGINS_DIR / args.slug
    if not root.exists():
        # need the current version on disk; fetch latest if missing
        print(f"  [fetch] {args.slug} latest (not on disk) ...")
        try:
            fr = wporg.download_plugin(args.slug)
            root, current = fr.path, fr.version
        except Exception as e:  # noqa: BLE001
            print(f"  [FAIL] {e}")
            return 1
    else:
        meta = wporg.read_local_meta(args.slug) or {}
        current = meta.get("version") or wporg.get_latest_version(args.slug)

    print(f"n-day version diff: {args.slug} (current v{current})")
    res = versiondiff.analyze(args.slug, root, current, prev_version=args.prev)
    if res["error"]:
        print(f"  [skip] {res['error']}")
        return 0

    findings = res["findings"]
    if args.category:
        findings = [f for f in findings if f["category"] == args.category]

    order = {"missing_authz": 0, "injection": 1, "removed_sink": 2}
    findings.sort(key=lambda f: order.get(f["category"], 9))

    print(f"\n=== {args.slug}: v{res['previous']} -> v{res['current']} — "
          f"{len(findings)} silent-fix candidate(s) ===")
    for f in findings[:args.limit]:
        ic = _ICON.get(f["category"], "•")
        print(f"\n{ic} [{f['category']}] {f['file']}:{f['new_line']}  "
              f"fn={f['enclosing_func'] or '?'}  signal={f['signal']}")
        print(f"    - old: {f['old_snippet'] or '(absent)'}")
        print(f"    + new: {f['new_snippet']}")
        print(f"    -> {f['note']}")
    if len(findings) > args.limit:
        print(f"\n  ... {len(findings) - args.limit} more (use --category to filter).")

    print("\n======================================")
    print(f"n-day Round Summary — {args.slug}")
    print(f"Compared:        v{res['previous']} -> v{res['current']}")
    for cat in ("missing_authz", "injection", "removed_sink"):
        n = sum(1 for f in res['findings'] if f['category'] == cat)
        print(f"{cat:16s} {n}")
    print(f"Next Step:       manual review + dynamic PoC against v{res['previous']} in local Docker")
    print("======================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
