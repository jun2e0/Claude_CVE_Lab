#!/usr/bin/env python
"""Offline tests for the VDP freshness filter (pick_targets --vdp / --max-age-years, venue gate).

Why this suite exists: on 2026-08-19 two dynamically-confirmed findings (wp-spam-question-filter
2020, book-now 2019) were wasted because the target selection did not filter by last_updated and
both plugins were 3+ years abandoned - out of Patchstack VDP scope. The filter now drops stale band
members at selection and warns at packaging. The dangerous failure mode is a SILENT keep of a stale
or undated plugin (rule 0-b), so the boundary and the missing/malformed-date cases are what matter.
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
import venue  # noqa: E402

FAILS = []


def check(name: str, got, want) -> None:
    ok = got == want
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}: got={got!r} want={want!r}")
    if not ok:
        FAILS.append(name)


def slugs(rows):
    return sorted(r["slug"] for r in rows)


def main() -> int:
    # cutoff is exactly N years before today
    cut = pick_targets.freshness_cutoff(3.0)
    expect_cut = (dt.date.today() - dt.timedelta(days=int(round(3.0 * 365.25)))).isoformat()
    check("freshness_cutoff(3) is 3y ago", cut, expect_cut)

    cut_d = dt.date.fromisoformat(cut)
    before = (cut_d - dt.timedelta(days=1)).isoformat()
    after = (cut_d + dt.timedelta(days=1)).isoformat()

    pool = [
        {"slug": "at-cutoff", "updated": cut},        # exactly cutoff -> FRESH (inclusive)
        {"slug": "day-after", "updated": after},      # newer -> FRESH
        {"slug": "day-before", "updated": before},    # older -> STALE
        {"slug": "book-now", "updated": "2019-12-11"},  # very old -> STALE
        {"slug": "blank", "updated": ""},             # missing -> UNKNOWN (must NOT be kept)
        {"slug": "no-key"},                           # missing key -> UNKNOWN
        {"slug": "malformed", "updated": "20240101"}, # no dashes -> UNKNOWN, never silently fresh
        {"slug": "slashed", "updated": "2024/01/01"}, # wrong sep -> UNKNOWN
    ]
    fresh, stale, unknown = pick_targets.apply_freshness(pool, cut)
    check("fresh set", slugs(fresh), ["at-cutoff", "day-after"])
    check("stale set", slugs(stale), ["book-now", "day-before"])
    check("unknown set (malformed/blank NOT kept)", slugs(unknown),
          ["blank", "malformed", "no-key", "slashed"])

    # a fresh pool must be left untouched
    allfresh = [{"slug": "a", "updated": after}, {"slug": "b", "updated": cut}]
    f2, s2, u2 = pick_targets.apply_freshness(allfresh, cut)
    check("all-fresh keeps all", (len(f2), len(s2), len(u2)), (2, 0, 0))

    # venue.stale_years + threshold
    old = venue.stale_years("2019-12-11")
    check("stale_years(2019) > 3", old is not None and old >= venue.VDP_MAX_AGE_YEARS, True)
    recent = venue.stale_years((dt.date.today() - dt.timedelta(days=30)).isoformat())
    check("stale_years(recent) < 3", recent is not None and recent < venue.VDP_MAX_AGE_YEARS, True)
    check("stale_years(garbage) is None", venue.stale_years("not-a-date"), None)
    check("stale_years(blank) is None", venue.stale_years(""), None)

    print("\n" + ("FRESHNESS TESTS PASS" if not FAILS else f"FAILURES: {FAILS}"))
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
