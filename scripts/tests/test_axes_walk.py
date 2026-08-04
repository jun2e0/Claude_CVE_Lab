"""Validation for engine 7's call-graph walkers: determinism, hop depth, and write sinks.

These cover a defect found on 2026-08-05 that no existing test could have caught, because every
axes test asserted on ONE run's output and the bug was that a second run disagreed.

`has_cap`, `reach_of`, `reaches_sensitive`, `mint_reach` and `writes_of` all did a depth-limited
DFS over `st["calls"]` / `st["callers"]`, which are SETS, sharing one `seen` across the whole
recursion.  So a function first reached down a long branch got marked seen, the depth cutoff threw
it away, and a SHORTER path to the same function was then pruned as already-visited.  Which branch
went first depended on set iteration order, i.e. on PYTHONHASHSEED.

Measured over 120 downloaded plugins: 9 of them (8%) produced different axis output under
PYTHONHASHSEED=0 vs =7 before the fix, and 0 after.  The worst case was wp-staging, where has_cap()
returned False under 4 of 5 seeds and turned ten capability-checked AJAX handlers into NO-GUARD
rows - the axis inventing unauthenticated entry points in a plugin that guards all of them.

Run:  python scripts/tests/test_axes_walk.py
"""
import hashlib
import io
import os
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import axes

FIXTURES = {
    # A guard that is reachable BOTH by a short path (handler -> short -> hub -> guard, 3 hops) and
    # by a long one (handler -> longA -> longB -> hub, putting hub at depth 3 and guard at 4, past
    # the budget).  The old walker, if it happened to take the long branch first, marked `hub` seen
    # at depth 3, found nothing under it, and then refused to revisit it from the short branch.
    "guard_two_paths.php": """<?php
function xxw_handler() { xxw_longA(); xxw_short(); }
function xxw_longA()   { xxw_longB(); }
function xxw_longB()   { xxw_hub(); }
function xxw_hub()     { xxw_guard(); }
function xxw_short()   { xxw_hub(); }
function xxw_guard()   { if ( ! current_user_can('manage_options') ) { wp_die(); } }
add_action('wp_ajax_xxw_go', 'xxw_handler');
""",
    # wp-staging's real shape, and the negative control for the fix: the guard is two hops out
    # through the plugin's own auth object.  It must read GUARDED, not NO-GUARD.
    "guard_wrapper.php": """<?php
class XxwAdmin {
    public function hooks() { add_action('wp_ajax_xxw_clone', array($this, 'ajaxClone')); }
    public function ajaxClone() {
        if ( ! $this->isAuthenticated() ) { return; }
        global $wpdb;
        $wpdb->query("DELETE FROM {$wpdb->prefix}xxw_clones");
    }
    private function isAuthenticated() { return $this->auth->isAuthenticatedRequest('xxw_nonce'); }
}
class XxwAuth {
    public function isAuthenticatedRequest($nonce) {
        return wp_verify_nonce($_REQUEST['nonce'], $nonce) && current_user_can('manage_options');
    }
}
""",
    # The positive control the wrapper case must not suppress: same plugin, same file, no guard
    # anywhere on the path.
    "no_guard.php": """<?php
function xxw_wipe() { xxw_do_wipe(); }
function xxw_do_wipe() { global $wpdb; $wpdb->query("TRUNCATE TABLE {$wpdb->prefix}xxw_logs"); }
add_action('wp_ajax_xxw_wipe', 'xxw_wipe');
""",
    # Write depth: the sink sits exactly 2 hops out (the wp-clone shape), and a sibling handler's
    # sink sits 3 hops out.  With WRITE_HOPS=2 the first must be seen and the second must not -
    # otherwise "2 hops" is not a budget, it is a decoration.
    "write_depth.php": """<?php
function xxw_two_hop() { xxw_mid2(); }
function xxw_mid2()    { xxw_sink2(); }
function xxw_sink2()   { $db = xxw_conn(); $db->query('UPDATE xxw_t SET a = 1'); }
add_action('wp_ajax_xxw_two', 'xxw_two_hop');

function xxw_three_hop() { xxw_m3a(); }
function xxw_m3a()       { xxw_m3b(); }
function xxw_m3b()       { xxw_sink3(); }
function xxw_sink3()     { $db = xxw_conn(); $db->query('DELETE FROM xxw_deep'); }
add_action('wp_ajax_xxw_three', 'xxw_three_hop');
""",
    # Negative control for the non-$wpdb SQL sink: dbDelta on activation is not a finding, and
    # CREATE TABLE is deliberately absent from the pattern.
    "create_table.php": """<?php
function xxw_activate() {
    global $wpdb;
    dbDelta("CREATE TABLE {$wpdb->prefix}xxw_data ( id bigint(20) NOT NULL );");
}
add_action('wp_ajax_xxw_activate', 'xxw_activate');
""",
}


def build(tmp: Path):
    for name, src in FIXTURES.items():
        (tmp / name).write_text(src, encoding="utf-8")


WORKER = r'''
import sys, io, hashlib, contextlib
sys.path.insert(0, sys.argv[1])
from rt import axes
from pathlib import Path
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    st = axes.scan(Path(sys.argv[2]))
    for name in axes.AXES:
        axes.AXES[name](Path(sys.argv[2]), st)
print(hashlib.sha1(buf.getvalue().encode()).hexdigest())
'''


def check(label, ok, detail=""):
    print("%s  %s" % ("PASS" if ok else "FAIL", label))
    if not ok and detail:
        print("        %s" % detail)
    return 0 if ok else 1


def main():
    fails = 0
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        build(tmp)
        buf = io.StringIO()
        with redirect_stdout(buf):
            st = axes.scan(tmp)

        # --- 1. the walker reaches a node by its SHORTEST path -----------------------------
        hub = [p for f, p in axes._walk("xxw_handler", st,
                                        lambda x: st["calls"].get(x, ()), 3) if f == "xxw_hub"]
        fails += check("_walk reaches a node by its shortest path (hub at depth 2, not 3)",
                       hub and len(hub[0]) == 3,
                       "path was %s" % (hub[0] if hub else "NOT REACHED",))

        # --- 2. and therefore the guard under it is found ---------------------------------
        fails += check("has_cap finds a guard reachable only via the shorter branch",
                       axes.has_cap("xxw_handler", st) is True)

        # --- 3. the wrapper shape (wp-staging) reads GUARDED ------------------------------
        fails += check("has_cap follows the plugin's own auth wrapper two hops out",
                       axes.has_cap("ajaxClone", st) is True)

        # --- 4. negative control: a genuinely unguarded handler stays unguarded ------------
        fails += check("has_cap did not become vacuously true (unguarded handler stays NO-GUARD)",
                       axes.has_cap("xxw_wipe", st) is False)

        # --- 5. write depth is a real budget ----------------------------------------------
        two = axes.writes_of("xxw_two_hop", st, max_hops=2)
        three = axes.writes_of("xxw_three_hop", st, max_hops=2)
        fails += check("writes_of finds a sink exactly 2 hops out", bool(two),
                       "found nothing from xxw_two_hop")
        fails += check("writes_of stops at the budget (3-hop sink not reported at max_hops=2)",
                       not three, "unexpectedly found %s" % (three,))
        fails += check("write path names the whole chain, not just the innermost function",
                       two and two[0][5] == ("xxw_two_hop", "xxw_mid2", "xxw_sink2"),
                       "path was %s" % (two[0][5] if two else None,))

        # --- 6. non-$wpdb SQL writes count; CREATE TABLE does not -------------------------
        fails += check("SQL write through a non-$wpdb handle is a write sink",
                       two and any("SQL write" in w[1] for w in two))
        fails += check("dbDelta CREATE TABLE is NOT a write sink",
                       not any("SQL write" in w[1] for w in axes.writes_of("xxw_activate", st, 2)))

        # --- 7. the whole axis output is byte-identical across hash seeds -----------------
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8") as fh:
            fh.write(WORKER)
            worker = fh.name
        digests = set()
        for seed in ("0", "1", "7", "12345"):
            out = subprocess.run(
                [sys.executable, worker, str(Path(__file__).resolve().parents[1]), str(tmp)],
                capture_output=True, text=True, env={**os.environ, "PYTHONHASHSEED": seed})
            digests.add(out.stdout.strip() or "ERR:" + out.stderr[-200:])
        os.unlink(worker)
        fails += check("axis output is identical under 4 different PYTHONHASHSEEDs",
                       len(digests) == 1, "got %d distinct digests: %s" % (len(digests), digests))

    total = 10
    print("\n%d/%d cases pass" % (total - fails, total))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
