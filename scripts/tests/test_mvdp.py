"""Regression for the Patchstack mVDP scope wiring (added 2026-08-21).

Covers:
  * rt/mvdp.py loader semantics (in_scope / entry / slug_set) against a temp snapshot.
  * pick_targets.py --mvdp: draws ONLY from the mVDP list, needs NO install band (user directive
    2026-08-21), and a band, when given, just filters it.

Run:  python scripts/tests/test_mvdp.py
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import mvdp  # noqa: E402

fails = 0


def ok(name, cond):
    global fails
    print("%s  %s" % ("PASS" if cond else "FAIL", name))
    fails += 0 if cond else 1


# ---- module loader against a temp snapshot -------------------------------------------------
tmp = Path(tempfile.mkdtemp()) / "mvdp_scope.json"
tmp.write_text(json.dumps({
    "fetched": "2026-08-21", "total_reported": 3, "count": 3,
    "programs": [
        {"slug": "in-a", "name": "In A", "kind": "Plugin", "active_installation": 1000},
        {"slug": "in-b", "name": "In B", "kind": "Theme", "active_installation": 50000},
        {"slug": "in-c", "name": "In C", "kind": "Plugin", "active_installation": 0},
    ],
}), encoding="utf-8")
_orig = mvdp.SCOPE_PATH
mvdp.SCOPE_PATH = tmp
try:
    ok("in_scope true for a listed slug", mvdp.in_scope("in-a"))
    ok("in_scope false for an unlisted slug", not mvdp.in_scope("collapsing-categories"))
    ok("in_scope false for empty slug", not mvdp.in_scope(""))
    ok("slug_set is exactly the three", mvdp.slug_set() == {"in-a", "in-b", "in-c"})
    ok("entry returns the record", (mvdp.entry("in-b") or {}).get("active_installation") == 50000)
    ok("entry returns None for missing", mvdp.entry("nope") is None)
finally:
    mvdp.SCOPE_PATH = _orig

# missing file -> empty skeleton, in_scope False (never crashes)
mvdp.SCOPE_PATH = Path(tempfile.mkdtemp()) / "does_not_exist.json"
try:
    ok("missing scope file -> empty, in_scope False", not mvdp.in_scope("anything"))
finally:
    mvdp.SCOPE_PATH = _orig

# ---- pick_targets.py --mvdp (integration; uses the real snapshot on disk) -------------------
scope_slugs = mvdp.slug_set()
if not scope_slugs:
    ok("SKIP pick integration (no scope file on disk - run refresh_mvdp_scope.py)", True)
else:
    def run(args):
        p = subprocess.run([sys.executable, str(SCRIPTS / "pick_targets.py"), *args],
                           capture_output=True, text=True, encoding="utf-8")
        slugs = [ln.strip() for ln in p.stdout.splitlines()
                 if ln.strip() and not ln.startswith("#")]
        return p.returncode, slugs

    rc, slugs = run(["--count", "3", "--random", "--seed", "42", "--mvdp"])
    ok("--mvdp with NO band exits 0 (band is optional here)", rc == 0)
    ok("--mvdp returned some targets", len(slugs) >= 1)
    ok("--mvdp targets are all in the mVDP scope", all(s in scope_slugs for s in slugs))
    # no-band default floor = installs>=1 (skips 0-install off-repo/premium entries we 404 on)
    def installs(s):
        try:
            return int((mvdp.entry(s) or {}).get("active_installation", 0) or 0)
        except Exception:
            return 0
    ok("--mvdp no-band default floor skips 0-install off-repo entries", all(installs(s) >= 1 for s in slugs))
    # --min 0 opts the 0-install entries back in (exit 0, still in scope)
    rc0, slugs0 = run(["--count", "5", "--min", "0", "--random", "--seed", "42", "--mvdp"])
    ok("--mvdp --min 0 opts 0-install entries back in (exit 0)", rc0 == 0 and all(s in scope_slugs for s in slugs0))

    rc2, slugs2 = run(["--count", "3", "--min", "1000", "--max", "10000", "--random",
                       "--seed", "7", "--mvdp"])
    ok("--mvdp with a band still exits 0", rc2 == 0)
    ok("--mvdp banded targets are all in scope", all(s in scope_slugs for s in slugs2))

    # a normal (non-mvdp) round with no band MUST still error - the hard rule is unchanged
    rc3, _ = run(["--count", "3", "--random", "--seed", "1"])
    ok("non-mvdp round with NO band still errors (band-question rule intact)", rc3 != 0)

print("\n%d checks, %d failed" % (11 + (0 if not scope_slugs else 8), fails))
sys.exit(1 if fails else 0)
