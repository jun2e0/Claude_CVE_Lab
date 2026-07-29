#!/usr/bin/env python
r"""Regression tests for two guard_sweep blind spots found in the 2026-07-29 round.

Both produced a WRONG-LOOKING-RIGHT answer, which is the failure mode protocol rule 0-b
is about, so each test asserts the thing that MUST NOT happen again:

  1. ads-txt 3.1.0 registers every handler as `__NAMESPACE__ . '\save'`. The sweep
     reported "0 entry point(s) scanned" — a silent zero on a plugin with 5 registrations.
  2. woo-razorpay 4.8.7 registers public REST routes with
     permission_callback => 'checkAuthCredentials', a function whose whole body is
     `return true;`. The sweep called those routes "[guarded]".

Run: python scripts/tests/test_guard_sweep_blindspots.py
"""
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

import guard_sweep as gs  # noqa: E402

NS_PLUGIN = """<?php
namespace Adstxt;

function save() {
    current_user_can( 'edit_ads_txt' ) || die;
    check_admin_referer( 'adstxt_save' );
}
add_action( 'admin_post_adstxt-save', __NAMESPACE__ . '\\save' );
add_action( 'wp_ajax_adstxt-save', __NAMESPACE__ . '\\save' );
add_action( 'wp_ajax_nopriv_other-thing', 'Adstxt\\\\other_handler' );

function other_handler() {
    echo 'no guard here';
}
"""

OPEN_PERM_PLUGIN = """<?php
function checkAuthCredentials()
{
    return true;
}

function reallyChecks( $request )
{
    return current_user_can( 'manage_options' );
}

function createWcOrder( $request ) { return array(); }
function adminOnlyThing( $request ) { return array(); }

function initRoutes() {
    register_rest_route(
        'rzp/v1', 'order/create',
        array(
            'methods'             => 'POST',
            'callback'            => 'createWcOrder',
            'permission_callback' => 'checkAuthCredentials',
        )
    );
    register_rest_route(
        'rzp/v1', 'admin/thing',
        array(
            'methods'             => 'POST',
            'callback'            => 'adminOnlyThing',
            'permission_callback' => 'reallyChecks',
        )
    );
}
"""


def _tree(name: str, src: str) -> Path:
    d = Path(tempfile.mkdtemp(prefix="gs_test_")) / name
    d.mkdir(parents=True)
    (d / "plugin.php").write_text(src, encoding="utf-8")
    return d


def test_namespaced_callbacks_are_seen():
    root = _tree("ads-txt", NS_PLUGIN)
    text = gs.strip_comments((root / "plugin.php").read_text(encoding="utf-8"))
    hooks = []
    for m in gs.REG.finditer(text):
        fn = m.group(3) or m.group(4) or m.group(5) or m.group(6) or m.group(7)
        hooks.append((m.group(1) + m.group(2), fn))
    names = {h for h, _ in hooks}
    assert "admin_post_adstxt-save" in names, f"__NAMESPACE__ concat not matched: {hooks}"
    assert "wp_ajax_adstxt-save" in names, f"__NAMESPACE__ concat not matched: {hooks}"
    assert "wp_ajax_nopriv_other-thing" in names, f"qualified literal not matched: {hooks}"
    # and the resolved names must be the BARE function names, or the function index misses
    assert ("admin_post_adstxt-save", "save") in hooks, hooks
    assert ("wp_ajax_nopriv_other-thing", "other_handler") in hooks, hooks

    # the resolved names must actually exist in the function index
    funcs = gs.index_functions(root)
    assert "save" in funcs and "other_handler" in funcs, sorted(funcs)
    print("ok  namespaced callbacks resolve (no silent zero)")


def test_return_true_permission_callback_is_open():
    root = _tree("woo-razorpay", OPEN_PERM_PLUGIN)
    funcs = gs.index_functions(root)
    assert gs.perm_callback_is_open("'checkAuthCredentials'", funcs), \
        "a permission_callback whose body is `return true;` must count as OPEN"
    assert gs.perm_callback_is_open("'__return_true'", funcs), "__return_true must stay OPEN"
    assert not gs.perm_callback_is_open("'reallyChecks'", funcs), \
        "a real capability check must NOT be reported as open"
    assert not gs.perm_callback_is_open("current_user_can( 'manage_options' )", funcs), \
        "an inline capability check must NOT be reported as open"
    print("ok  return-true permission_callback is treated as no guard")


def main() -> int:
    test_namespaced_callbacks_are_seen()
    test_return_true_permission_callback_is_open()
    print("\nall guard_sweep blind-spot tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
