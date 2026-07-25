#!/usr/bin/env python
"""Offline regression for rt.versiondiff (Tier-3 n-day discovery).

diff_trees is pure: build a synthetic old/new plugin tree and assert the silent
security fixes are surfaced with the right category.
"""
import sys
import tempfile
from pathlib import Path

try:
    # cp949 consoles choke on the em-dash / arrows these tests print (see CLAUDE.md).
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WS / "scripts"))
from rt import versiondiff as vd  # noqa: E402


def tree(files: dict):
    d = Path(tempfile.mkdtemp())
    for name, content in files.items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("<?php\n" + content, encoding="utf-8")
    return d


CASES = []


def case(name):
    def deco(fn):
        CASES.append((name, fn))
        return fn
    return deco


@case("added authorization guard -> missing_authz n-day")
def c1():
    old = tree({"h.php": """
function do_import(){
  update_option('k', $_POST['v']);
}
"""})
    new = tree({"h.php": """
function do_import(){
  if(!current_user_can('manage_options')) wp_die('no');
  update_option('k', $_POST['v']);
}
"""})
    f = vd.diff_trees(old, new)
    return any(x.category == "missing_authz" and "current_user_can" in x.signal for x in f)


@case("added esc_html around echo -> injection n-day")
def c2():
    old = tree({"o.php": "function show(){ echo $_GET['name']; }"})
    new = tree({"o.php": "function show(){ echo esc_html($_GET['name']); }"})
    f = vd.diff_trees(old, new)
    return any(x.category == "injection" and "esc_html" in x.signal for x in f)


@case("added prepare around query -> injection n-day")
def c3():
    old = tree({"q.php": 'function g(){ global $wpdb; $wpdb->query("SELECT * FROM t WHERE id=".$_GET["id"]); }'})
    new = tree({"q.php": 'function g(){ global $wpdb; $wpdb->query($wpdb->prepare("SELECT * FROM t WHERE id=%d", $_GET["id"])); }'})
    f = vd.diff_trees(old, new)
    return any(x.category == "injection" for x in f)


@case("removed dangerous sink -> removed_sink n-day")
def c4():
    # NB: use readfile (LFI sink), NOT eval($_POST...) — the latter is a webshell
    # signature that Windows Defender quarantines from the temp file mid-test.
    old = tree({"e.php": "function run(){ readfile($_GET['file']); }"})
    new = tree({"e.php": "function run(){ /* removed */ return false; }"})
    f = vd.diff_trees(old, new)
    return any(x.category == "removed_sink" for x in f)


@case("no security change -> no findings")
def c5():
    old = tree({"x.php": "function a(){ return 1; }"})
    new = tree({"x.php": "function a(){ return 2; }"})
    f = vd.diff_trees(old, new)
    return len(f) == 0


@case("previous_version ordering")
def c6():
    versions = ["1.0", "1.4.5", "1.4.6", "1.10.0", "2.0"]
    return (vd.previous_version(versions, "1.10.0") == "1.4.6"
            and vd.previous_version(versions, "2.0") == "1.10.0"
            and vd.previous_version(versions, "1.0") is None)


def main():
    fails = 0
    for name, fn in CASES:
        try:
            ok = fn()
        except Exception as e:  # noqa: BLE001
            ok = False
            print(f"  [*** ERROR ***] {name}: {e}")
        print(f"  [{'PASS' if ok else '*** FAIL ***'}] {name}")
        fails += not ok
    print(f"\n{'ALL PASS' if not fails else str(fails)+' FAILED'}  ({len(CASES)-fails}/{len(CASES)})")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
