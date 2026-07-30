#!/usr/bin/env python
"""Offline tests for pick_targets --band-scan early exit.

The point of the early exit is to stop paging once whole pages sit below the band floor. If the
rule is too eager it silently drops band members - the same class of failure as protocol rule 0-b -
so the cases that MUST NOT stop are the ones that matter here.
"""
import datetime as dt
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import pick_targets  # noqa: E402
from pick_targets import BAND_SCAN_MARGIN, _cache_path, should_stop_paging  # noqa: E402

BAND_MIN = 50_000
FAILS = []


def check(name: str, got, want) -> None:
    ok = got == want
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f"  got={got} want={want}"))
    if not ok:
        FAILS.append(name)


def main() -> int:
    print("band-scan early exit")

    # --- MUST NOT stop -------------------------------------------------------------------
    check("page full of band members -> keep going",
          should_stop_paging([200_000, 90_000, 50_000], BAND_MIN, 0), (False, 0))
    check("mixed page (some above the floor) -> keep going, streak resets",
          should_stop_paging([60_000, 30_000, 10_000], BAND_MIN, 2), (False, 0))
    check("one dip below the floor is not proof (popular is a score, not a sort)",
          should_stop_paging([30_000, 20_000], BAND_MIN, 0), (False, 1))
    check(f"{BAND_SCAN_MARGIN - 1} consecutive dips still not enough",
          should_stop_paging([30_000], BAND_MIN, BAND_SCAN_MARGIN - 2),
          (False, BAND_SCAN_MARGIN - 1))
    check("no band floor given (browse=updated intake) -> never stops early",
          should_stop_paging([10, 20, 30], None, 99), (False, 0))

    # --- MUST stop -----------------------------------------------------------------------
    check(f"{BAND_SCAN_MARGIN} consecutive pages fully below the floor -> stop",
          should_stop_paging([30_000], BAND_MIN, BAND_SCAN_MARGIN - 1),
          (True, BAND_SCAN_MARGIN))
    check("empty page -> stop (ran off the end of the listing)",
          should_stop_paging([], BAND_MIN, 0), (True, 0))

    # --- boundary ------------------------------------------------------------------------
    check("a plugin exactly AT the floor keeps the sweep alive",
          should_stop_paging([BAND_MIN], BAND_MIN, 2), (False, 0))

    # --- cache keys must not collide across intake modes ---------------------------------
    plain = _cache_path("popular", 60)
    band = _cache_path("popular", 60, 250, BAND_MIN)
    check("band-scan cache file differs from the plain listing", plain != band, True)
    check("band floor is part of the cache key",
          _cache_path("popular", 60, 250, 10_000) != band, True)

    # --- --auto top-up: which band members count as "worth another look" -----------------
    print("\nauto top-up (updated_since_our_scan)")
    listing = [
        {"slug": "fresh-upstream", "active_installs": 60_000, "last_updated": "2026-07-29 10:00am GMT"},
        {"slug": "we-are-current", "active_installs": 60_000, "last_updated": "2026-07-01 10:00am GMT"},
        {"slug": "never-downloaded", "active_installs": 60_000, "last_updated": "2026-07-20 10:00am GMT"},
        {"slug": "out-of-band-low", "active_installs": 9_000, "last_updated": "2026-07-29 10:00am GMT"},
        {"slug": "out-of-band-high", "active_installs": 9_000_000, "last_updated": "2026-07-29 10:00am GMT"},
        {"slug": "no-date", "active_installs": 60_000, "last_updated": ""},
    ]
    # we looked at these two on 2026-07-10; 'never-downloaded' is absent on purpose
    looked = dt.datetime(2026, 7, 10, 12, 0).timestamp()
    pick_targets.last_touched = lambda: {"fresh-upstream": looked, "we-are-current": looked,
                                         "out-of-band-low": looked, "no-date": looked}
    rows = {r["slug"]: r["cat"] for r in pick_targets.updated_since_our_scan(listing, BAND_MIN, 2_000_000)}
    check("upstream moved after our last look -> included",
          rows.get("fresh-upstream"), "rescan:updated-upstream")
    check("never downloaded -> included", rows.get("never-downloaded"), "rescan:never-downloaded")
    check("we are already current -> excluded", "we-are-current" in rows, False)
    check("below the band -> excluded", "out-of-band-low" in rows, False)
    check("above the band -> excluded", "out-of-band-high" in rows, False)
    check("no upstream date -> excluded (cannot compare)", "no-date" in rows, False)

    print()
    if FAILS:
        print(f"band-scan: {len(FAILS)} FAILED: {', '.join(FAILS)}")
        return 1
    print("band-scan: all 16 cases passed (5 that MUST NOT stop early, 4 that MUST NOT be re-picked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
