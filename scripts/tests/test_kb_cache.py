"""Regression test for the kb._load_all() incremental record cache.

A cache that never goes stale is the whole point, so the cases below are written
to FAIL if the cache serves old data.  Every case first primes the cache with a
read, then changes the directory, then reads again and asserts the change is
visible.  If someone "optimises" _load_all() into a plain memoise, or keys it on
a directory-wide count/watermark, cases 3-5 break:

  case 3  edit in place       -> count unchanged, only mtime moves
  case 4  delete              -> a merge-only cache would keep the dead record
  case 5  swap (del + add)    -> count identical before and after; this is exactly
                                 what mark_manual_fp() does (findings/ -> failed/)

Run:  python scripts/tests/test_kb_cache.py
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb  # noqa: E402

FAILURES: list[str] = []


def check(label: str, ok: bool) -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {label}")
    if not ok:
        FAILURES.append(label)


def write(p: Path, rec: dict) -> None:
    p.write_text(json.dumps(rec), encoding="utf-8")
    # Some filesystems have coarse mtime granularity; make the change unambiguous
    # so the test measures the CACHE, not the clock.
    t = time.time() + 10
    os.utime(p, (t, t))


def ids(dirp: Path) -> set[str]:
    return {r.get("id") for r in kb._load_all(dirp)}


def main() -> int:
    tmp = Path(__file__).resolve().parent / "_tmp_kb_cache"
    if tmp.exists():
        for f in tmp.glob("*.json"):
            f.unlink()
    tmp.mkdir(parents=True, exist_ok=True)
    kb.invalidate_cache()

    print("case 1: empty dir")
    check("no records", ids(tmp) == set())

    print("case 2: add a record -> appears")
    write(tmp / "a.json", {"id": "a", "status": "Candidate"})
    check("sees 'a'", ids(tmp) == {"a"})

    print("case 3: edit in place (count unchanged, mtime moves) -> new value wins")
    write(tmp / "a.json", {"id": "a", "status": "FalsePositive"})
    recs = {r["id"]: r for r in kb._load_all(tmp)}
    check("status updated to FalsePositive", recs["a"].get("status") == "FalsePositive")

    print("case 4: delete -> disappears")
    write(tmp / "b.json", {"id": "b", "status": "Candidate"})
    check("sees a+b", ids(tmp) == {"a", "b"})
    (tmp / "b.json").unlink()
    check("'b' is gone", ids(tmp) == {"a"})

    print("case 5: swap - delete one, add one (count identical) -> both changes seen")
    before = ids(tmp)
    (tmp / "a.json").unlink()
    write(tmp / "c.json", {"id": "c", "status": "Candidate"})
    after = ids(tmp)
    check("count really is unchanged (guards the test itself)", len(before) == len(after))
    check("'a' dropped and 'c' added", after == {"c"})

    print("case 6: returned records are copies - mutating one must not poison the cache")
    got = kb._load_all(tmp)
    got[0]["status"] = "MUTATED-BY-CALLER"
    check("cache still clean", kb._load_all(tmp)[0].get("status") == "Candidate")

    print("case 7: _write_record / _delete_record keep the cache honest immediately")
    kb._write_record(tmp, "d", {"id": "d", "status": "Confirmed"})
    check("write is visible with no mtime wait", "d" in ids(tmp))
    kb._delete_record(tmp, "d")
    check("delete is visible with no mtime wait", "d" not in ids(tmp))

    print("case 8: a second process's change is picked up (scandir, not in-process state)")
    kb._load_all(tmp)  # prime
    write(tmp / "e.json", {"id": "e", "status": "Candidate"})  # simulates an external writer
    check("external add is seen", "e" in ids(tmp))

    # ---- on-disk consolidated cache (the layer that kills the cold start) --------
    print("case 9: the on-disk cache is actually written and reused")
    disk = kb._disk_cache_path(tmp)
    check("cache file exists after a load", disk.exists())
    kb.invalidate_cache()                       # simulate a brand-new process
    check("fresh process still sees c+e", ids(tmp) == {"c", "e"})

    print("case 10: a STALE on-disk cache must never win over the real directory")
    # Records deleted while 'the process was not running' must not come back...
    kb.invalidate_cache()
    (tmp / "e.json").unlink()
    check("deleted record does not resurrect from disk cache", ids(tmp) == {"c"})
    # ...and edits made while it was not running must be picked up.
    kb.invalidate_cache()
    write(tmp / "c.json", {"id": "c", "status": "EDITED-OFFLINE"})
    recs = {r["id"]: r for r in kb._load_all(tmp)}
    check("offline edit is seen", recs["c"].get("status") == "EDITED-OFFLINE")

    print("case 11: a corrupt on-disk cache degrades to a re-parse, not a wrong answer")
    kb.invalidate_cache()
    disk.write_text("{not json at all", encoding="utf-8")
    check("still correct with corrupt cache", ids(tmp) == {"c"})

    for f in tmp.glob("*.json"):
        f.unlink()
    tmp.rmdir()
    if disk.exists():
        disk.unlink()
    kb.invalidate_cache()

    print()
    if FAILURES:
        print(f"FAILED ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("all kb cache cases passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
