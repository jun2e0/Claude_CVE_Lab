#!/usr/bin/env python
"""Regression for rt.dataflow (Tier-2 interprocedural + Tier-3 second-order).

Synthetic cases exercise the flows the single-line engine 1 CANNOT reach:
  1. multi-hop assignment chain
  2. string-concatenation propagation
  3. interprocedural (tainted arg -> callee param -> sink)
  4. cross-file interprocedural
  5. second-order (stored via update_option, read via get_option, reaches sink)
  6. sanitized chain must NOT be flagged (kill on sanitize)
  7. hardcoded (untainted) sink must NOT be flagged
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
from rt import dataflow  # noqa: E402


def run(files: dict):
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for name, content in files.items():
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("<?php\n" + content, encoding="utf-8")
        return dataflow.scan_tree(root, "t", "1.0")


def has(findings, vclass, sink_substr=None):
    return any(f.vuln_class == vclass and (sink_substr is None or sink_substr in f.sink)
              for f in findings)


CASES = []


def case(name):
    def deco(fn):
        CASES.append((name, fn))
        return fn
    return deco


@case("1 multi-hop assignment chain -> echo (xss)")
def c1():
    f = run({"a.php": """
function h(){
  $a = $_GET['x'];
  $b = $a;
  $c = $b;
  echo $c;
}
"""})
    return has(f, "xss")


@case("2 string-concat propagation -> wpdb->query (sqli)")
def c2():
    f = run({"a.php": """
function h(){
  global $wpdb;
  $id = $_POST['id'];
  $sql = "SELECT * FROM t WHERE id=" . $id;
  $wpdb->query($sql);
}
"""})
    return has(f, "sqli")


@case("3 interprocedural: tainted arg -> callee param -> sink")
def c3():
    f = run({"a.php": """
function sink_it($p){
  echo $p;
}
function entry(){
  sink_it($_GET['x']);
}
"""})
    return has(f, "xss")


@case("4 cross-file interprocedural")
def c4():
    f = run({
        "entry.php": "function entry(){ render($_REQUEST['q']); }",
        "render.php": "function render($v){ echo $v; }",
    })
    return has(f, "xss")


@case("5 second-order stored->read -> sink")
def c5():
    f = run({"a.php": """
function save(){
  update_option('myk', $_POST['v']);
}
function show(){
  $x = get_option('myk');
  echo $x;
}
"""})
    ok = has(f, "xss")
    so = any("second-order" in (fx.message or "") for fx in f if fx.vuln_class == "xss")
    return ok and so


@case("6 sanitized chain must NOT flag")
def c6():
    f = run({"a.php": """
function h(){
  $a = sanitize_text_field($_GET['x']);
  $b = $a;
  echo esc_html($b);
}
"""})
    return not has(f, "xss")


@case("7 hardcoded value must NOT flag")
def c7():
    f = run({"a.php": """
function h(){
  $a = "constant";
  $b = $a;
  echo $b;
}
"""})
    return not has(f, "xss")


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
