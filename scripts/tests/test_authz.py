#!/usr/bin/env python
"""Regression for authz.py (engine 4).

Covers three generations of the same idea - a guard that is not authorization:
  #2 missing-authZ          : nopriv handler with no guard at all
  #3 public-nonce           : nopriv handler guarded ONLY by a nonce the plugin
                              itself mints on a public page
  #4 runtime dispatch       : nopriv handler whose own body reads and writes
                              nothing, but which hands request data to
                              do_shortcode()/call_user_func() - so its blast
                              radius is whatever else the site registers.
                              (contact-form-7-dynamic-text-extension 5.0.6,
                              2026-07-28: scored surface 0.0 and fell to Tier 3.)

The on-disk cases depend on plugins that are gitignored and re-fetched, so they
skip on a fresh clone. Everything that must never regress is therefore ALSO
covered by synthetic fixtures that always run - a suite that silently skips its
whole body is worse than no suite (CLAUDE.md rule 0-b).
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
from rt import authz, config  # noqa: E402

# --------------------------------------------------------------- fixtures
# The DTX shape: nopriv ajax -> thin handler -> helper that calls do_shortcode()
# on request data, guarded only by a nonce the plugin mints for logged-out
# visitors via wp_enqueue_scripts.
DISPATCH_PHP = """<?php
function rt_enqueue_front() {
    wp_localize_script('rt', 'rt_obj', array('n' => wp_create_nonce('rt_public_ajax')));
}
add_action('wp_enqueue_scripts', 'rt_enqueue_front');

function rt_render_value($value) {
    return do_shortcode('[' . $value . ']');
}

function rt_ajax_handler() {
    if (wp_verify_nonce(rt_array_get('n', $_POST), 'rt_public_ajax') !== 1) {
        wp_die();
    }
    $out = array();
    foreach ($_POST['shortcodes'] as $field) {
        $out[] = rt_render_value(sanitize_text_field($field['value']));
    }
    wp_die(json_encode($out));
}
add_action('wp_ajax_nopriv_rt_dispatch', 'rt_ajax_handler');
"""

# Must NOT flag: a real capability check gates the unauthenticated path.
GUARDED_PHP = """<?php
function rt_guarded_handler() {
    if (!current_user_can('manage_options')) {
        wp_die();
    }
    $out = do_shortcode('[' . $_POST['v'] . ']');
    update_option('rt_thing', $out);
}
add_action('wp_ajax_nopriv_rt_guarded', 'rt_guarded_handler');
"""

# Must NOT flag: the dispatched tag is a literal, so nothing is attacker-chosen.
CONSTANT_PHP = """<?php
function rt_constant_handler() {
    echo do_shortcode('[rt_static_banner]');
}
add_action('wp_ajax_nopriv_rt_constant', 'rt_constant_handler');
"""


def _scan(src: str, name: str):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / f"{name}.php").write_text(src, encoding="utf-8")
        return authz.scan_tree(root, name, "1.0.0")


def main():
    fails = skipped = 0

    # ---- synthetic: always run ------------------------------------------
    f = _scan(DISPATCH_PHP, "rt-dispatch")
    hit = [x for x in f if "rt_ajax_handler" in x.code]
    ok = bool(hit)
    print(f"  [{'PASS' if ok else '*** FAIL ***'}] dispatch: nopriv handler reaching "
          f"do_shortcode() via a helper is flagged ({ok})")
    fails += not ok
    if hit:
        sev_ok = hit[0].severity_hint == "high"
        print(f"  [{'PASS' if sev_ok else '*** FAIL ***'}] dispatch: nonce minted on "
              f"wp_enqueue_scripts is scored as PUBLIC -> severity high "
              f"(got {hit[0].severity_hint}, guards={hit[0].guards})")
        fails += not sev_ok

    f = _scan(GUARDED_PHP, "rt-guarded")
    ok = not [x for x in f if "rt_guarded_handler" in x.code]
    print(f"  [{'PASS' if ok else '*** FAIL ***'}] negative: capability-checked nopriv "
          f"handler NOT flagged ({ok})")
    fails += not ok

    f = _scan(CONSTANT_PHP, "rt-constant")
    ok = not [x for x in f if "rt_constant_handler" in x.code]
    print(f"  [{'PASS' if ok else '*** FAIL ***'}] negative: do_shortcode() on a literal "
          f"tag NOT flagged ({ok})")
    fails += not ok

    # ---- on-disk corpus: skip if the plugin was not re-fetched ----------
    mc_root = config.PLUGINS_DIR / "mycred-toolkit"
    pto_root = config.PLUGINS_DIR / "projectopia-core"
    dtx_root = config.PLUGINS_DIR / "contact-form-7-dynamic-text-extension"

    if mc_root.exists():
        f_mc = authz.scan_tree(mc_root, "mycred-toolkit", "1.4.6")
        hit_mc = any("mycred_gi_import_data" in f.code for f in f_mc)
        print(f"  [{'PASS' if hit_mc else '*** FAIL ***'}] mycred: nopriv mycred_gi_import_data flagged ({hit_mc})")
        fails += not hit_mc
    else:
        print("  [SKIP] mycred-toolkit not on disk")
        skipped += 1

    if pto_root.exists():
        f_pto = authz.scan_tree(pto_root, "projectopia-core", "5.1.25.2")
        tko = [f for f in f_pto if "pto_edit_client_contact" in f.code]
        hit_pto = bool(tko)
        print(f"  [{'PASS' if hit_pto else '*** FAIL ***'}] projectopia: nopriv pto_edit_client_contact flagged ({hit_pto})")
        fails += not hit_pto
        if tko:
            print(f"        sev={tko[0].severity_hint}  guards={tko[0].guards}")
        over = [f for f in f_pto if "pto_client_update_details" in f.code]
        ok_neg = not over
        print(f"  [{'PASS' if ok_neg else '*** FAIL ***'}] projectopia: ownership-guarded pto_client_update_details NOT flagged ({ok_neg})")
        fails += not ok_neg
    else:
        print("  [SKIP] projectopia-core not on disk")
        skipped += 1

    if dtx_root.exists():
        f_dtx = authz.scan_tree(dtx_root, "contact-form-7-dynamic-text-extension", "5.0.6")
        tko = [f for f in f_dtx if "wpcf7dtx_js_handler" in f.code]
        ok = bool(tko) and tko[0].severity_hint == "high"
        print(f"  [{'PASS' if ok else '*** FAIL ***'}] dtx 5.0.6: nopriv wpcf7dtx flagged high ({ok})")
        fails += not ok
    else:
        print("  [SKIP] contact-form-7-dynamic-text-extension not on disk")
        skipped += 1

    print(f"\n{'ALL PASS' if not fails else str(fails)+' FAILED'}  ({skipped} skipped)")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
