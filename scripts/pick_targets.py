#!/usr/bin/env python
"""Pick vulnerability-prone WordPress plugins to scan.

Instead of the hardened mega-popular plugins, target the profile that actually
yields findings: feature-heavy add-on categories at MODERATE install counts
(real code + real usage, but far less security scrutiny) — e.g. lastudio
(Elementor addon, ~10k installs).

Two intake modes:
  * default (high-risk categories): query several vuln-rich category search
    terms, keep plugins in the install band, drop already-scanned.
  * --all (whole directory): enumerate the plugin directory by `browse`
    (updated|new|popular|top-rated) instead of categories. `updated`/`new` target
    freshly-changed / newly-published plugins (current code + least scrutiny =
    highest live-bug odds) and remove the category blind spot.

Selection within the collected band pool:
  * default: lowest install count first (less scrutiny first).
  * --random: uniformly random sample within the band (use --seed to reproduce).

Usage:
  python scripts/pick_targets.py --count 30 --min 1000 --max 1000000
  python scripts/pick_targets.py --count 30 --min 1000 --max 50000 --all --browse updated
  python scripts/pick_targets.py --count 30 --min 1000 --max 1000000 --all --random
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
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
    """Slugs already downloaded or recorded, to avoid re-scanning.

    Measured 2026-07-27: this cost 104s, of which kb.load_failed() alone was 103s
    for 13,580 shard files - and all we want from those records is one field,
    `target`. That full parse happened on EVERY round.

    So the slug set is cached and keyed on the KB's shape: the record COUNT plus
    the newest mtime in each shard directory. Adding, touching or removing any
    record changes the key and the cache is rebuilt, so a stale entry can never
    cause an already-scanned plugin to be picked again - which is the only thing
    that would actually matter here.
    """
    have = {p.name for p in config.PLUGINS_DIR.iterdir() if p.is_dir()}

    dirs = [config.KNOWLEDGE_DIR / "findings", config.KNOWLEDGE_DIR / "failed"]
    key_parts, files = [], []
    for d in dirs:
        fs = list(d.glob("*.json")) if d.is_dir() else []
        files.append(fs)
        newest = max((f.stat().st_mtime for f in fs), default=0.0)
        key_parts.append(f"{d.name}:{len(fs)}:{newest:.0f}")
    key = "|".join(key_parts)

    cp = config.WORKSPACE / ".cache" / "directory" / "scanned_slugs.json"
    if cp.exists():
        try:
            blob = json.loads(cp.read_text(encoding="utf-8"))
            if blob.get("key") == key:
                return have | set(blob["slugs"])
        except Exception as e:  # noqa: BLE001
            print(f"# warn: slug cache unreadable ({e}); rebuilding", file=sys.stderr)

    t0 = time.time()
    slugs = set()
    for fs in files:
        for f in fs:
            try:
                slugs.add(json.loads(f.read_text(encoding="utf-8")).get("target"))
            except Exception:  # noqa: BLE001, S112
                continue
    slugs.discard(None)
    cp.parent.mkdir(parents=True, exist_ok=True)
    cp.write_text(json.dumps({"key": key, "slugs": sorted(slugs)}), encoding="utf-8")
    print(f"# scanned-slug set rebuilt from {sum(len(f) for f in files)} KB records "
          f"in {time.time()-t0:.0f}s -> cached", file=sys.stderr)
    return have | slugs


def _consider(p: dict, cat: str, seen: dict, skip: set, mn: int, mx: int) -> None:
    slug = p.get("slug", "")
    installs = int(p.get("active_installs", 0) or 0)
    if not slug or slug in seen or slug in skip:
        return
    if mn <= installs <= mx:
        seen[slug] = {"slug": slug, "installs": installs,
                      "name": p.get("name", "")[:40],
                      "updated": p.get("last_updated", "")[:10],
                      "cat": cat}


def collect_categories(skip: set, mn: int, mx: int) -> dict:
    """High-risk category intake (the default)."""
    seen: dict[str, dict] = {}
    for term in CATEGORIES:
        try:
            for p in wporg.search_plugins(search=term, per_page=60):
                _consider(p, term, seen, skip, mn, mx)
        except Exception as e:  # noqa: BLE001
            print(f"# warn: '{term}' query failed: {e}", file=sys.stderr)
    return seen


def _cache_path(browse: str, pages: int) -> Path:
    return config.WORKSPACE / ".cache" / "directory" / f"{browse}_{pages}.json"


def fetch_directory(browse: str, pages: int, ttl_hours: float,
                    refresh: bool) -> tuple[list[dict], str]:
    """Raw wordpress.org directory listing for `browse`, with a TTL cache.

    Measured 2026-07-27: ~2.0s per page, so the default --pages 200 costs ~6.7
    minutes of purely repeated work when several rounds run the same day. The
    listing (slug / installs / last_updated) barely moves hour to hour, so it is
    cached here.

    ONLY the raw listing is cached. The already-scanned exclusion is always read
    live from the KB by the caller, so a stale cache can never hand back a plugin
    that has since been scanned.

    Returns (plugins, source) where source describes what actually happened - the
    caller prints it, because a tool that silently serves stale data is the same
    failure mode as protocol rule 0-b.
    """
    cp = _cache_path(browse, pages)
    if not refresh and cp.exists():
        try:
            blob = json.loads(cp.read_text(encoding="utf-8"))
            age_h = (time.time() - blob["fetched_at"]) / 3600.0
            if age_h < ttl_hours:
                return blob["plugins"], (f"cache {cp.name}, age {age_h:.1f}h "
                                         f"(< ttl {ttl_hours}h), {len(blob['plugins'])} plugins")
        except Exception as e:  # noqa: BLE001
            print(f"# warn: cache unreadable ({e}); refetching", file=sys.stderr)

    plugins: list[dict] = []
    t0 = time.time()
    for page in range(1, pages + 1):
        try:
            batch = wporg.query_plugins(browse=browse, per_page=100, page=page)
        except Exception as e:  # noqa: BLE001
            print(f"# warn: browse={browse} page={page} failed: {e}", file=sys.stderr)
            break
        if not batch:
            break  # ran off the end of the directory
        plugins.extend(batch)

    cp.parent.mkdir(parents=True, exist_ok=True)
    slim = [{"slug": p.get("slug", ""), "active_installs": p.get("active_installs", 0),
             "name": p.get("name", "")[:60], "last_updated": p.get("last_updated", "")}
            for p in plugins]
    cp.write_text(json.dumps({"fetched_at": time.time(), "browse": browse,
                              "pages": pages, "plugins": slim}), encoding="utf-8")
    return slim, f"fetched {len(slim)} plugins in {time.time()-t0:.0f}s -> cached {cp.name}"


def collect_all(skip: set, mn: int, mx: int, browse: str, pages: int,
                ttl_hours: float = 6.0, refresh: bool = False) -> tuple[dict, str]:
    """Whole-directory intake via `browse` pagination (--all)."""
    plugins, source = fetch_directory(browse, pages, ttl_hours, refresh)
    seen: dict[str, dict] = {}
    for p in plugins:
        _consider(p, f"browse:{browse}", seen, skip, mn, mx)
    return seen, source


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--count", type=int, default=25)
    ap.add_argument("--min", type=int, default=1000, help="min active installs")
    ap.add_argument("--max", type=int, default=60000, help="max active installs")
    ap.add_argument("--all", action="store_true",
                    help="draw from the whole directory (browse) instead of high-risk categories")
    ap.add_argument("--browse", default="updated",
                    choices=["updated", "new", "popular", "top-rated"],
                    help="--all intake order (default: updated = freshly-changed plugins)")
    ap.add_argument("--pages", type=int, default=40,
                    help="--all: directory pages to scan for the band pool (per_page=100)")
    ap.add_argument("--random", action="store_true",
                    help="pick uniformly at random within the band instead of lowest-installs-first")
    ap.add_argument("--seed", type=int, default=None, help="RNG seed for --random (reproducible)")
    ap.add_argument("--include-scanned", action="store_true")
    ap.add_argument("--cache-ttl", type=float, default=6.0, metavar="HOURS",
                    help="--all: reuse the cached directory listing if younger than this "
                         "(default 6). The listing costs ~2s/page, so --pages 200 is ~6.7min "
                         "of repeated work when several rounds run the same day.")
    ap.add_argument("--refresh", action="store_true",
                    help="--all: ignore the cached listing and refetch from wordpress.org")
    args = ap.parse_args()

    skip = set() if args.include_scanned else already_have()

    if args.all:
        seen, src = collect_all(skip, args.min, args.max, args.browse, args.pages,
                                args.cache_ttl, args.refresh)
        intake = f"all/browse={args.browse}"
        print(f"# directory: {src}")
    else:
        seen = collect_categories(skip, args.min, args.max)
        intake = "high-risk categories"

    pool = list(seen.values())
    if args.random:
        if args.seed is not None:
            random.seed(args.seed)
        random.shuffle(pool)
        picked = pool[:args.count]
        order = "random"
    else:
        picked = sorted(pool, key=lambda x: x["installs"])[:args.count]
        order = "lowest-installs-first"

    print(f"# {len(picked)}/{len(pool)} targets (installs {args.min}-{args.max}, "
          f"intake={intake}, order={order})", file=sys.stderr)
    for r in picked:
        print(f"# {r['installs']:>7}  {r['updated']}  {r['cat']:<22} {r['name']}", file=sys.stderr)
        print(r["slug"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
