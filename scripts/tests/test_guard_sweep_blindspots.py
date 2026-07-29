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


STATIC_CALLBACK_PLUGIN = """<?php
if ( version_compare( PHP_VERSION, '5.3', '>=' ) ) {
    add_action( 'wp_ajax_nopriv_hm_backdrop_run', 'HM\\Backdrop\\Server::spawn' );
} else {
    add_action( 'wp_ajax_nopriv_hm_backdrop_run', 'HM_Backdrop_Server::spawn' );
}

class HM_Backdrop_Server {
    public function run() {
        $data = get_transient( 'hm_backdrop-' . $_POST['key'] );
        $result = call_user_func_array( $data['callback'], $data['params'] );
    }
    public static function spawn() {
        $server = new HM_Backdrop_Server();
        $server->run();
    }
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


def test_static_method_string_callback_is_seen():
    """backupwordpress 3.14: `add_action('wp_ajax_nopriv_x', 'Ns\\Class::method')`.

    Before 2026-07-29 this matched nothing, so the sweep printed
    "NO-GUARD hypotheses: 0" for a plugin whose nopriv handler reaches
    call_user_func_array() on transient-supplied data. The silent zero is the bug.
    """
    root = _tree("backupwordpress", STATIC_CALLBACK_PLUGIN)
    text = gs.strip_comments((root / "plugin.php").read_text(encoding="utf-8"))
    hooks = []
    for m in gs.REG.finditer(text):
        fn = (m.group(3) or m.group(4) or m.group(5) or m.group(6)
              or m.group(7) or m.group(8))
        hooks.append((m.group(1) + m.group(2), fn))
    assert hooks, "static-method string callback matched nothing (silent zero)"
    assert ("wp_ajax_nopriv_hm_backdrop_run", "spawn") in hooks, hooks
    # both branches of the version_compare must resolve to the same bare method
    assert len([h for h in hooks if h[0] == "wp_ajax_nopriv_hm_backdrop_run"]) == 2, hooks

    # and the captured name has to exist in the function index, or the body is never read
    funcs = gs.index_functions(root)
    assert "spawn" in funcs and "run" in funcs, sorted(funcs)

    # engine 4 must see it too -- the same registration is invisible there otherwise
    from rt import authz  # noqa: PLC0415
    m4 = authz.NOPRIV_AJAX_RE.search(text)
    assert m4 is not None, "rt/authz.py NOPRIV_AJAX_RE still blind to 'Ns\\Class::method'"
    assert authz._handler_name(m4, 1) == "spawn", authz._handler_name(m4, 1)
    print("ok  static-method string callbacks resolve in guard_sweep AND engine 4")


def main() -> int:
    test_namespaced_callbacks_are_seen()
    test_return_true_permission_callback_is_open()
    test_static_method_string_callback_is_seen()
    print("\nall guard_sweep blind-spot tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
