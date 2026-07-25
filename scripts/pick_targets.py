#!/usr/bin/env python
"""Pick vulnerability-prone WordPress plugins to scan.

Instead of the hardened mega-popular plugins, target the profile that actually
yields findings: feature-heavy add-on categories at MODERATE install counts
(real code + real usage, but far less security scrutiny) — e.g. lastudio
(Elementor addon, ~10k installs).

Selection = query several high-risk categories, keep plugins whose active
installs fall in a band, drop ones already scanned, rank by install count
(lower = less scrutiny first).

Usage:
  python scripts/pick_targets.py --count 25 > slugs.txt
  python scripts/pick_targets.py --count 25 --min 1000 --max 60000
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import wporg, kb, config  # noqa: E402

# Categories historically rich in WordPress plugin vulnerabilities.
CATEGORIES = [
    # diverse vuln backgrounds: forms/import (SQLi,upload), access/auth (BAC,privesc),
    # redirect/URL (open-redirect), db/code (SQLi,RCE), media (LFI,upload)
    "quiz survey builder", "wp all import", "product feed", "wishlist compare",
    "redirect manager", "url shortener", "database manager", "code snippets",
    "activity log audit", "two factor login", "user role editor",
    "content restriction membership", "ajax live search", "image optimizer",
    "watermark image", "qr code generator", "webhook automation", "sms notification",
    "store locator map", "video embed", "frontend dashboard", "custom admin menu",
    "bulk edit", "duplicate post", "media replace", "advanced custom form",
    # --- 2026-07-25 expansion: the original 26 categories' 10k-1M pools were exhausted;
    # add further vuln-rich categories (frontend submission, upload, access control, payment,
    # file ops, user content) to open a fresh unscanned pool.
    "lms learning management", "booking appointment reservation", "event calendar management",
    "forum community", "photo gallery", "job board listing", "business directory",
    "real estate property", "donation crowdfunding", "backup migration", "file manager",
    "popup builder", "social login", "email newsletter", "poll voting",
    "review testimonial", "chat live support", "invoice billing", "table builder",
    "slider carousel", "landing page builder", "cookie consent gdpr",
    "maintenance mode coming soon", "custom post type", "form builder",
]


def already_have() -> set[str]:
    """Slugs already downloaded or recorded, to avoid re-scanning."""
    have = {p.name for p in config.PLUGINS_DIR.iterdir() if p.is_dir()}
    have |= {e.get("target") for e in kb.load_findings() + kb.load_failed()}
    return have


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--count", type=int, default=25)
    ap.add_argument("--min", type=int, default=1000, help="min active installs")
    ap.add_argument("--max", type=int, default=60000, help="max active installs")
    ap.add_argument("--include-scanned", action="store_true")
    args = ap.parse_args()

    skip = set() if args.include_scanned else already_have()
    seen: dict[str, dict] = {}
    for term in CATEGORIES:
        try:
            for p in wporg.search_plugins(search=term, per_page=60):
                slug = p.get("slug", "")
                installs = int(p.get("active_installs", 0) or 0)
                if not slug or slug in seen or slug in skip:
                    continue
                if args.min <= installs <= args.max:
                    seen[slug] = {"slug": slug, "installs": installs,
                                  "name": p.get("name", "")[:40],
                                  "updated": p.get("last_updated", "")[:10],
                                  "cat": term}
        except Exception as e:  # noqa: BLE001
            print(f"# warn: '{term}' query failed: {e}", file=sys.stderr)

    ranked = sorted(seen.values(), key=lambda x: x["installs"])[: args.count]
    print(f"# {len(ranked)} targets (installs {args.min}-{args.max}), ranked by install count",
          file=sys.stderr)
    for r in ranked:
        print(f"# {r['installs']:>7}  {r['updated']}  {r['cat']:<22} {r['name']}", file=sys.stderr)
        print(r["slug"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
