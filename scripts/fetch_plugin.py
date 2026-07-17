#!/usr/bin/env python
"""Download the LATEST stable version of one or more WordPress plugins.

Usage:
  python scripts/fetch_plugin.py contact-form-7 wordpress-seo
  python scripts/fetch_plugin.py --popular 20
  python scripts/fetch_plugin.py --file slugs.txt
  python scripts/fetch_plugin.py contact-form-7 --force
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from rt import wporg  # noqa: E402


def collect_slugs(args) -> list[str]:
    slugs: list[str] = list(args.slugs)
    if args.file:
        for line in Path(args.file).read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                slugs.append(line)
    if args.popular:
        slugs += [p["slug"] for p in wporg.query_plugins("popular", args.popular)]
    # de-dup preserving order
    seen, out = set(), []
    for s in slugs:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("slugs", nargs="*", help="plugin slugs")
    ap.add_argument("--popular", type=int, metavar="N", help="also fetch top N popular")
    ap.add_argument("--file", help="file with one slug per line")
    ap.add_argument("--force", action="store_true", help="re-download even if latest")
    args = ap.parse_args()

    slugs = collect_slugs(args)
    if not slugs:
        ap.error("no slugs given (pass slugs, --popular N, or --file)")

    print(f"Fetching {len(slugs)} plugin(s), always resolving latest stable...\n")
    ok = fail = 0
    for res in wporg.download_many(slugs, force=args.force):
        if isinstance(res, Exception):
            fail += 1
            print(f"  [FAIL] {res}")
            continue
        ok += 1
        tag = "cached-latest" if res.already_latest else "downloaded"
        print(f"  [{tag}] {res.slug} v{res.version}  sha256={res.sha256[:12]}...")
    print(f"\nDone. {ok} ok, {fail} failed. -> plugins/")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
