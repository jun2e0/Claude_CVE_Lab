#!/usr/bin/env python
"""Refresh the Patchstack mVDP scope snapshot used by venue.py and pick_targets.py --mvdp.

Pulls the whole managed-VDP directory from Patchstack's public API and writes a deduped snapshot to
platforms/wordpress/mvdp_scope.json. Re-run whenever the scope may have changed (vendors join/leave).

  python scripts/refresh_mvdp_scope.py            # fetch + write
  python scripts/refresh_mvdp_scope.py --dry-run  # fetch + report, do not write

The API returns 25 programs per page under recentlyAdded.results, with pagination.last_page and a
top-level `total`. The `total` counts one duplicate slug that the paginated results contain, so the
deduped `count` is typically total-1 (announced in the output; do not silently reconcile it).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # noqa: BLE001
    pass

import requests  # noqa: E402

from rt import mvdp  # noqa: E402

API = "https://vdp.patchstack.com/api/database/vdp?page="
HEADERS = {"Accept": "application/json", "User-Agent": "Mozilla/5.0 research"}
KEEP = ("slug", "name", "kind", "active_installation", "vendor_contact", "maxBounty", "platform")


def fetch_all() -> tuple[dict, int]:
    """Return ({slug: program}, total_reported). Sequential + politely spaced."""
    rows: dict[str, dict] = {}
    total_reported = 0
    last = 49
    page = 1
    while page <= last:
        for attempt in range(3):
            try:
                j = requests.get(API + str(page), timeout=30, headers=HEADERS).json()
                total_reported = j.get("total", total_reported)
                ra = j.get("recentlyAdded", {}) or {}
                last = (ra.get("pagination", {}) or {}).get("last_page", last)
                for it in ra.get("results", []) or []:
                    slug = it.get("slug")
                    if slug:
                        rows[slug] = {k: it.get(k, "") for k in KEEP}
                break
            except Exception as e:  # noqa: BLE001
                if attempt == 2:
                    print(f"# warn: page {page} failed after retries: {e}", file=sys.stderr)
                time.sleep(0.5)
        time.sleep(0.1)
        page += 1

    # also merge the `featured` block from page 1 (usually a subset, but be safe)
    try:
        j = requests.get(API + "1", timeout=30, headers=HEADERS).json()
        for it in (j.get("featured", {}) or {}).get("results", []) or []:
            slug = it.get("slug")
            if slug:
                rows.setdefault(slug, {k: it.get(k, "") for k in KEEP})
    except Exception:  # noqa: BLE001
        pass
    return rows, total_reported


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dry-run", action="store_true", help="fetch and report but do not write")
    args = ap.parse_args()

    rows, total_reported = fetch_all()
    programs = sorted(rows.values(), key=lambda x: x.get("slug", ""))
    kinds: dict[str, int] = {}
    for p in programs:
        kinds[p.get("kind", "?")] = kinds.get(p.get("kind", "?"), 0) + 1

    snapshot = {
        "source": "https://vdp.patchstack.com/api/database/vdp",
        "fetched": dt.date.today().isoformat(),
        "total_reported": total_reported,
        "count": len(programs),
        "by_kind": kinds,
        "programs": programs,
    }

    print(f"# fetched {len(programs)} unique programs (API total={total_reported}); by kind: {kinds}")
    if total_reported and total_reported != len(programs):
        print(f"# note: API total {total_reported} vs {len(programs)} unique slugs "
              f"(difference = duplicate slug(s) in the paginated data)")

    if args.dry_run:
        print("# --dry-run: not written")
        return 0

    mvdp.SCOPE_PATH.parent.mkdir(parents=True, exist_ok=True)
    mvdp.SCOPE_PATH.write_text(json.dumps(snapshot, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"# wrote {mvdp.SCOPE_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
