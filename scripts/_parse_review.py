#!/usr/bin/env python3
"""Parse an engine1-deep-review workflow journal.jsonl and print structured findings.
Usage: python scripts/_parse_review.py <journal.jsonl> [--min-conf medium]
"""
import json, sys

path = sys.argv[1]
results = []
for line in open(path, encoding="utf-8"):
    try:
        j = json.loads(line)
    except Exception:
        continue
    if j.get("type") != "result":
        continue
    r = j["result"]
    if isinstance(r, str):
        try:
            r = json.loads(r)
        except Exception:
            continue
    if isinstance(r, dict) and "results" in r:  # top-level workflow return
        results.extend(r["results"])
    elif isinstance(r, dict) and "slug" in r:
        results.append(r)

# dedup by slug (last wins)
by_slug = {}
for r in results:
    if isinstance(r, dict) and r.get("slug"):
        by_slug[r["slug"]] = r

order = {"high": 0, "medium": 1, "low": 2}
allf = []
for slug, r in by_slug.items():
    for f in r.get("findings", []):
        f = dict(f); f["_slug"] = slug
        allf.append(f)
allf.sort(key=lambda f: order.get((f.get("confidence") or "low").lower(), 3))

print(f"=== {len(by_slug)} plugins reviewed, {len(allf)} raw findings ===\n")
print("--- FINDINGS (by confidence) ---")
for f in allf:
    print(f"[{(f.get('confidence') or '?').upper():6}] {f['_slug']:42} {f.get('vuln_class'):22} entry={f.get('entry'):11} dyn={f.get('needs_dynamic')}")
    print(f"         @ {f.get('file')}:{f.get('line')}  ep={f.get('entry_point')}")
    print(f"         sink={f.get('sink')}")
    print(f"         {f.get('summary')}")
    print(f"         exploit: {f.get('exploitability')}")
    print(f"         VDP: {f.get('vdp_eligible')}")
    print()

print("\n--- PER-PLUGIN unauth entrypoints + notes ---")
for slug, r in sorted(by_slug.items(), key=lambda kv: -len(kv[1].get('findings', []))):
    print(f"* {slug:42} unauth_ep={r.get('entrypoints_unauth')} findings={len(r.get('findings',[]))}")
    if r.get("notes"):
        print(f"    notes: {r['notes'][:300]}")
