"""Resolve KB aggregate conflicts the way CLAUDE.md prescribes.

sinks/, sources/ and core/knowledge/patches/ are NOT record-per-file: they are cumulative
aggregates keyed by a signature, holding an integer `count` plus an `examples` list. Taking one
side silently discards the other person's observations, so:

    count    -> ours + theirs - base        (keep both increments)
    examples -> union, order preserved, original cap respected
    anything else -> ours if present, else theirs
"""
import json
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def stage(path: str, num: int):
    """Read a merge stage: 1=base, 2=ours, 3=theirs. Returns None when absent."""
    r = subprocess.run(["git", "show", f":{num}:{path}"], capture_output=True)
    if r.returncode != 0 or not r.stdout.strip():
        return None
    try:
        return json.loads(r.stdout.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None


def merge(base, ours, theirs):
    out = dict(theirs or {})
    out.update({k: v for k, v in (ours or {}).items()})

    b = int((base or {}).get("count", 0) or 0)
    o = int((ours or {}).get("count", 0) or 0)
    t = int((theirs or {}).get("count", 0) or 0)
    out["count"] = max(o + t - b, max(o, t))

    o_ex = list((ours or {}).get("examples", []) or [])
    t_ex = list((theirs or {}).get("examples", []) or [])
    cap = max(len(o_ex), len(t_ex), 10)
    seen, union = set(), []
    for item in o_ex + t_ex:
        key = json.dumps(item, sort_keys=True) if not isinstance(item, str) else item
        if key in seen:
            continue
        seen.add(key)
        union.append(item)
        if len(union) >= cap:
            break
    if o_ex or t_ex:
        out["examples"] = union
    return out


def main() -> int:
    conflicted = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=U"],
        capture_output=True, text=True, check=True).stdout.split()
    targets = [p for p in conflicted
               if "/knowledge/sinks/" in p or "/knowledge/sources/" in p
               or "core/knowledge/patches/" in p]
    done = 0
    for path in targets:
        base, ours, theirs = stage(path, 1), stage(path, 2), stage(path, 3)
        if ours is None and theirs is None:
            print("SKIP (unparseable both sides):", path)
            continue
        merged = merge(base, ours, theirs)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(merged, fh)
        subprocess.run(["git", "add", path], check=True)
        done += 1
        print(f"merged count={merged.get('count')} examples={len(merged.get('examples', []))}  {path}")
    print(f"\nresolved {done}/{len(targets)} aggregate conflicts")
    remaining = subprocess.run(["git", "diff", "--name-only", "--diff-filter=U"],
                               capture_output=True, text=True, check=True).stdout.split()
    if remaining:
        print("still conflicted (handle by hand):")
        for r in remaining:
            print("  ", r)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
