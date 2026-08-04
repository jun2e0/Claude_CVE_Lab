"""Measure what raising the nonce axis's write-tracing depth costs.

The axis followed ONE call hop out of a handler, and that under-ranked the worst handler in
wp-clone-by-wp-academy (round 2026-08-04b).  Before raising the default, measure the price on a
real corpus rather than guessing: for each plugin, run the nonce axis at hops = 1, 2, 3 and count
(a) starred rows, (b) handlers that gained a write sink they did not have before.

Usage:  python scripts/_measure_write_hops.py [N_PLUGINS] [--seed S]
"""
import contextlib
import io
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import axes  # noqa: E402
from rt.config import PLATFORM_DIR  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else 120
SEED = 20260805
for i, a in enumerate(sys.argv):
    if a == "--seed":
        SEED = int(sys.argv[i + 1])

roots = sorted(p for p in (PLATFORM_DIR / "plugins").iterdir() if p.is_dir())
random.Random(SEED).shuffle(roots)
roots = roots[:N]
print("corpus: %d plugins (seed %d)" % (len(roots), SEED))

HOPS = [1, 2, 3]
totals = {h: {"starred": 0, "rows": 0, "writes": 0} for h in HOPS}
gained = {2: [], 3: []}          # handlers that became starred at this depth
t0 = time.time()

for n, root in enumerate(roots, 1):
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            st = axes.scan(root)
    except Exception as e:  # noqa: BLE001
        print("  !! parse failed %s: %s" % (root.name, e))
        continue
    per_hop = {}
    for h in HOPS:
        axes.WRITE_HOPS = h
        try:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rows = axes.axis_nonce(root, st)
        except Exception as e:  # noqa: BLE001
            print("  !! nonce axis failed %s h=%d: %s" % (root.name, h, e))
            per_hop[h] = []
            continue
        per_hop[h] = rows
        totals[h]["starred"] += len(rows)
        totals[h]["rows"] += buf.getvalue().count("\n    [")
        totals[h]["writes"] += buf.getvalue().count("        WRITE ")
    for h in (2, 3):
        prev = {r[2] for r in per_hop.get(h - 1, [])}     # r[2] = handler function name
        for r in per_hop.get(h, []):
            if r[2] not in prev:
                gained[h].append((root.name, r[2], r[0], r[1]))
    if n % 20 == 0:
        print("  ... %d/%d  (%.0fs)" % (n, len(roots), time.time() - t0))

axes.WRITE_HOPS = 2
print("\n%-6s %-9s %-9s %-9s" % ("hops", "starred", "printed", "WRITE lines"))
for h in HOPS:
    print("%-6d %-9d %-9d %-9d" % (h, totals[h]["starred"], totals[h]["rows"], totals[h]["writes"]))

for h in (2, 3):
    print("\nhandlers newly STARRED at hops=%d (%d):" % (h, len(gained[h])))
    for slug, func, reach, tag in gained[h][:40]:
        print("    %-38s %-34s [%s | %s]" % (slug, func, reach, tag))
    if len(gained[h]) > 40:
        print("    ... and %d more" % (len(gained[h]) - 40))
print("\nelapsed %.0fs" % (time.time() - t0))
