#!/usr/bin/env python
"""Scan a single WordPress plugin (latest version) for vulnerabilities.

Pipeline: fetch latest -> engine1 custom taint (main) + engine2 semgrep
(cross-check) -> cross-verify FP/TP -> persist to knowledge base -> report.

Usage:
  python scripts/scan_plugin.py contact-form-7
  python scripts/scan_plugin.py wordpress-seo --no-semgrep
  python scripts/scan_plugin.py some-plugin --force
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    # utf-8 so unicode (em-dash, emoji) prints on cp949/other consoles; line-buffer for live progress
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
except Exception:
    pass

from rt import pipeline, kb  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("slug", help="plugin slug (wordpress.org)")
    ap.add_argument("--no-semgrep", action="store_true", help="skip engine2 (semgrep)")
    ap.add_argument("--no-dataflow", action="store_true",
                    help="skip engine1b (interprocedural/second-order dataflow taint)")
    ap.add_argument("--no-axes", action="store_true",
                    help="skip engine7 (VDP-class axes). Turning this off drops the only ranked "
                         "coverage of SQLi/XSS/upload/POI/nonce shapes - say so if you use it.")
    ap.add_argument("--force", action="store_true", help="re-download even if latest")
    ap.add_argument("--limit", type=int, default=None, help="max findings to print")
    args = ap.parse_args()

    print(f"Scanning {args.slug} ...")
    result = pipeline.scan_plugin(
        args.slug, use_semgrep=not args.no_semgrep, force_fetch=args.force,
        use_axes=not args.no_axes,
        use_dataflow=not args.no_dataflow,
    )
    pipeline.print_diff_findings(result, limit=args.limit)
    print(f"\nKB summary: {kb.summary()}")
    print(f"Report: {result['report']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
