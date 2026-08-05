#!/usr/bin/env python
"""Bulk-scan many WordPress plugins (always latest version) for vulnerabilities.

For each plugin: fetch latest -> engine1 custom taint + engine2 semgrep ->
cross-verify -> persist (success AND failure) -> per-plugin report. Sequential
and rate-limited so we don't hammer wordpress.org. Results accumulate in the
knowledge base and are consulted on subsequent runs.

Usage:
  python scripts/bulk_scan.py --popular 20
  python scripts/bulk_scan.py --file slugs.txt
  python scripts/bulk_scan.py contact-form-7 wordpress-seo woocommerce
  python scripts/bulk_scan.py --popular 50 --no-semgrep
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    # utf-8 so unicode (em-dash, emoji) prints on cp949/other consoles; line-buffer for live progress
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
except Exception:
    pass

from rt import pipeline, wporg, kb, report, config, triage  # noqa: E402


def collect_slugs(args) -> list[str]:
    slugs: list[str] = list(args.slugs)
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                slugs.append(line)
    if args.popular:
        slugs += [p["slug"] for p in wporg.query_plugins("popular", args.popular)]
    seen, out = set(), []
    for s in slugs:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("slugs", nargs="*", help="explicit plugin slugs")
    ap.add_argument("--popular", type=int, metavar="N", help="scan top N popular plugins")
    # --slugs-file is an alias, not a second option: coverage_reconcile.py (the tool you run at the
    # END of the same round, on the SAME file) spells it --slugs-file, and typing that here is an
    # argparse error. Cost me two aborted starts in one session before I stopped blaming myself and
    # made the two tools accept the same word.
    ap.add_argument("--file", "--slugs-file", dest="file",
                    help="file with one slug per line")
    ap.add_argument("--no-semgrep", action="store_true", help="skip engine2 (semgrep)")
    ap.add_argument("--no-dataflow", action="store_true",
                    help="skip engine1b (interprocedural/second-order dataflow taint)")
    ap.add_argument("--no-axes", action="store_true",
                    help="skip engine7 (VDP-class axes). Turning this off drops the only ranked "
                         "coverage of SQLi/XSS/upload/POI/nonce shapes - say so if you use it.")
    ap.add_argument("--force", action="store_true", help="re-download even if latest")
    ap.add_argument("--tier1", type=int, default=triage.DEFAULT_K1, metavar="N",
                    help=f"engine-1 Tier 1 (full manual read) bucket size "
                         f"(default {triage.DEFAULT_K1})")
    ap.add_argument("--tier2", type=int, default=triage.DEFAULT_K2, metavar="N",
                    help=f"engine-1 Tier 2 (flow-slice read) bucket size "
                         f"(default {triage.DEFAULT_K2}). Tier 1 + Tier 2 = the whole round: "
                         "tier 3 (recon only) was retired 2026-07-30, so anything beyond these "
                         "buckets is reported as NOT COVERED, not as a tier.")
    args = ap.parse_args()

    slugs = collect_slugs(args)
    if not slugs:
        ap.error("no slugs (pass slugs, --popular N, or --file)")

    print(f"Bulk scan: {len(slugs)} plugin(s). Starting KB: {kb.summary()}\n")
    results = []
    for i, slug in enumerate(slugs, 1):
        print(f"[{i}/{len(slugs)}] {slug}")
        try:
            res = pipeline.scan_plugin(
                slug, use_semgrep=not args.no_semgrep, force_fetch=args.force,
                use_axes=not args.no_axes,
                use_dataflow=not args.no_dataflow,
            )
            results.append(res)
        except Exception as e:  # noqa: BLE001 - keep the bulk run going
            print(f"  [FAIL] {e}")
            results.append({"slug": slug, "version": "", "positives": 0, "fps": 0,
                            "top": "-", "error": str(e)})
        if i < len(slugs):
            time.sleep(config.DOWNLOAD_DELAY)

    # engine-1 triage: bucket the scanned plugins into 3 manual-review tiers by
    # attack surface (weighted toward BAC / interprocedural — the taint-blind classes).
    results = triage.assign_tiers(results, k1=args.tier1, k2=args.tier2)
    summary_path = report.bulk_summary(results)
    total_pos = sum(r.get("positives", 0) for r in results)
    total_fp = sum(r.get("fps", 0) for r in results)
    print("\n======================================")
    print("Bulk Round Summary")
    print(f"Plugins:         {len(results)}")
    print(f"Candidates:      {total_pos}")
    print(f"FalsePos(x-ver): {total_fp}")
    print(f"KB now:          {kb.summary()}")
    print(f"Summary report:  {summary_path.relative_to(config.WORKSPACE)}")
    print("======================================")
    # engine-1 manual-review plan (which plugins to deep-read, and how deeply)
    print("\n" + "\n".join(triage.review_plan_md(results)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
