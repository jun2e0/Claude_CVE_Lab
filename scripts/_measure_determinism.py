"""How often did the axes give a different answer to the same plugin on a different run?

The walkers (has_cap / reach_of / reaches_sensitive / mint_reach / writes_of) shared one `seen` set
across a depth-limited DFS over SETS, so which paths got pruned depended on PYTHONHASHSEED.  This
runs the OLD committed axes.py and the working-tree one over the same corpus in two subprocesses
with different hash seeds, and reports how many plugins disagree with themselves.

Usage:  python scripts/_measure_determinism.py [N] [--rev HEAD]
"""
import subprocess
import sys
import tempfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

ROOT = Path(__file__).resolve().parent.parent
N = int(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else 120
REV = "HEAD"
for i, a in enumerate(sys.argv):
    if a == "--rev":
        REV = sys.argv[i + 1]

WORKER = r'''
import sys, io, contextlib, random, hashlib, importlib
sys.path.insert(0, sys.argv[1])
from rt.config import PLATFORM_DIR
axes = importlib.import_module("rt." + sys.argv[3])
from pathlib import Path
n = int(sys.argv[2])
roots = sorted(p for p in (PLATFORM_DIR / "plugins").iterdir() if p.is_dir())
random.Random(20260805).shuffle(roots)
for root in roots[:n]:
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            st = axes.scan(root)
            for name in ("sqli", "xss", "upload", "poi", "rce", "authbypass", "nonce"):
                axes.AXES[name](root, st)
        print("%s\t%s" % (root.name, hashlib.sha1(buf.getvalue().encode()).hexdigest()))
    except Exception as e:
        print("%s\tERROR %s" % (root.name, e))
'''


def run(module: str, seed: str) -> dict:
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as fh:
        fh.write(WORKER)
        worker = fh.name
    out = subprocess.run([sys.executable, worker, str(ROOT / "scripts"), str(N), module],
                         capture_output=True, text=True, cwd=ROOT,
                         env={**__import__("os").environ, "PYTHONHASHSEED": seed})
    if out.returncode != 0:
        print(out.stderr[-2000:])
    res = {}
    for line in out.stdout.splitlines():
        if "\t" in line:
            k, v = line.split("\t", 1)
            res[k] = v
    return res


def compare(label: str, module: str):
    a, b = run(module, "0"), run(module, "7")
    common = sorted(set(a) & set(b))
    diff = [k for k in common if a[k] != b[k]]
    print("%-22s %3d plugins compared, %3d DISAGREE between hash seeds (%.0f%%)"
          % (label, len(common), len(diff), 100.0 * len(diff) / max(len(common), 1)))
    for k in diff[:15]:
        print("        %s" % k)
    if len(diff) > 15:
        print("        ... and %d more" % (len(diff) - 15))
    return diff


print("corpus: %d plugins\n" % N)
# The old module has to live INSIDE the real rt package: it uses relative imports, and
# config.py derives WORKSPACE from its own __file__, so a copy in a temp dir resolves
# PLATFORM_DIR to somewhere that does not exist and every scan silently returns nothing.
# (First cut of this script did exactly that and reported "0 plugins compared".)
old = ROOT / "scripts" / "rt" / "_axes_baseline.py"
try:
    blob = subprocess.run(["git", "show", "%s:scripts/rt/axes.py" % REV],
                          capture_output=True, cwd=ROOT)
    old.write_bytes(blob.stdout)
    compare("BEFORE (%s)" % REV, "_axes_baseline")
finally:
    old.unlink(missing_ok=True)
compare("AFTER (working tree)", "axes")
