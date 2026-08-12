#!/usr/bin/env python3
"""Close deep-series batch-2 round 1 (band 10k-100k, seed 30021).

Zero submittable / zero dynamically-confirmed. The strongest lead -- styler-for-wpforms
nonce-only AJAX writes -- was DYNAMICALLY tested in the Docker lab and disproven: a
subscriber cannot obtain the sfwf_wpforms_ultimate_nonce because WordPress core enforces
the registered plugin-page capability (manage_options) at the admin.php level and wp_die's
any ?page=sfwf_wpforms_ultimate load, before admin_enqueue_scripts mints/outputs the nonce.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_deep_b2r1.txt").read().split())

REASON = {
 # ── styler-for-wpforms 3.8 (DYNAMICALLY VERIFIED FP) ──────────────────
 ("styler-for-wpforms","broken_access_control"): "sfwf_save_styler_settings / sfwf_save_ultimate_settings / sfwf_delete_forms_styles are nonce-only (wp_verify_nonce('sfwf_wpforms_ultimate_nonce'), no current_user_can). The nonce is minted in admin_enqueue_scripts() gated only by $_GET['page']==='sfwf_wpforms_ultimate'. This LOOKS low-priv-reachable, but DYNAMIC TEST in the lab disproved it: a real subscriber (manage_options=no, confirmed) loading /wp-admin/index.php?page=sfwf_wpforms_ultimate OR /wp-admin/profile.php?page=sfwf_wpforms_ultimate gets 'WordPress > Error / not allowed' (HTTP wp_die) because core enforces the registered submenu-page cap (add_submenu_page(...,'manage_options','sfwf_wpforms_ultimate',...)) at the admin.php level, BEFORE admin_enqueue_scripts fires -- so the nonce is never output to them; admin-ajax.php does not enqueue it either; and the token cannot be forged without the server nonce salt. The nonce is therefore effectively a manage_options gate. FP.",

 # ── woocustomizer 2.6.5 ───────────────────────────────────────────────
 ("woocustomizer","php_object_injection"): "save_meta_boxes runs on the 'save_post' hook (edit_post context), storing custom fields via update_post_meta(...,validate_field(...)); update_post_meta serializes/unserializes on its own round-trip, so no attacker-supplied serialized object is injected. The axis 'REST-PARAM' tag is wrong (it is $_REQUEST inside a save_post handler). Edit_post-gated, no POI. FP.",
 ("woocustomizer","xss"): "woocommerce.php:1282 echoes $suffix = product meta 'wcz_pps_qty_suffix' / option 'wcz-product-qty-suffix' on the front end; both are written only by edit_products (shop_manager) / manage_options. Admin/shop-manager self-XSS, no low-priv write path. FP.",

 # ── cookies-for-comments 0.5.5 ────────────────────────────────────────
 ("cookies-for-comments","options_write"): "The settings page cfc_config_page (admin_menu) checks current_user_can('manage_options') + check_admin_referer('cfc') before any update_option. Admin-gated. FP.",
 ("cookies-for-comments","xss"): "The flagged echoes on the settings form output the literal strings 'selected'/'checked' from ternaries comparing get_option() values, not the values themselves; and the page is manage_options+nonce gated. FP.",
 ("cookies-for-comments","header_injection"): "header('Content-type: text/css') is a fixed literal with no user input; the CSS/img payload delivery serves a constant content type. FP.",

 # ── asesor-cookies-para-la-ley-en-espana 1.0.46 ───────────────────────
 ("asesor-cookies-para-la-ley-en-espana","options_write"): "handle_save_settings() is reached only after current_user_can('manage_options') + check_admin_referer('cdp_cookies_admin_action','cdp_cookies_nonce'); the option values are sanitize_key/allowlisted ('top'|'tools', boolean) and script content is wp_kses_post'd unless the user has unfiltered_html. The AJAX handlers (ajax_delete_cookie/ajax_audit_detected) also check manage_options + check_ajax_referer. Admin-gated. FP.",

 # ── elespare 4.1.0 ────────────────────────────────────────────────────
 ("elespare","xss"): "class-metabox.php echoes ternaries producing literal CSS class fragments (e.g. is_string($list_post)?'select-all':'render--post has-option'); the stored value itself is not emitted, and the metabox is an edit_post admin context. FP.",

 # ── modular-connector 3.2.1 ───────────────────────────────────────────
 ("modular-connector","php_object_injection"): "src/config/hashing.php:31 update_option($optionName, wp_generate_password(64)|bin2hex(random_bytes(32))) stores a freshly GENERATED random hashing key -- no attacker input and no unserialize of request data. The axis 'maybe_unserialize (key=None)' is a mis-analysis. FP.",

 # ── woo-vietnam-checkout 2.1.6 ────────────────────────────────────────
 ("woo-vietnam-checkout","xss"): "admin-order-functions.php:166 echoes $k/$v from WC_Countries::get_states('VN') (WooCommerce's built-in province list) into an admin order-list filter dropdown; the date fields are esc_attr'd. Values are plugin/WC data, not customer input, in a shop_manager admin context. FP.",

 # ── woocommerce-advanced-free-shipping 1.1.7.1 ────────────────────────
 ("woocommerce-advanced-free-shipping","xss"): "wp-conditions/admin-functions.php:73 echoes $args['type'] which in the 'text'/'number' switch case is a fixed literal, and _wafs_shipping_method_conditions is written on the manage_woocommerce shipping-settings screen; name/value/id are esc_attr'd. Admin self-XSS at most. FP.",

 # ── woocommerce-pay-for-payment 2.2.2 ─────────────────────────────────
 ("woocommerce-pay-for-payment","broken_access_control"): "pay4payment_rated_ajax_handler (wp_ajax, no nonce/cap) only does update_option('woocommerce_pay4pay_admin_footer_text_rated', 1) -- a FIXED option set to a FIXED value that dismisses the 'please rate this plugin' admin-footer nag. Genuine CWE-862 but negligible impact (no sensitive sink, no attacker-controlled data). Not submittable.",
}

def main():
    closed, skipped, missing = 0, [], []
    for e in list(kb.load_findings()):
        if e.get("target") not in SLUGS:
            continue
        if str(e.get("status","")).lower() != "candidate":
            continue
        key = (e.get("target"), e.get("vuln_class"))
        reason = REASON.get(key)
        if not reason:
            skipped.append(key); continue
        r = kb.mark_manual_fp(e.get("target"), e.get("file"), int(e.get("line", -1)), reason)
        if r in ("moved","ok","recorded",True) or (isinstance(r,str) and r not in ("not_found","refused_confirmed")):
            closed += 1
        else:
            missing.append((e.get("id"), e.get("file"), e.get("line"), r))
    print("closed:", closed)
    if skipped:
        from collections import Counter; print("NO-REASON:", Counter(skipped))
    if missing: print("mark issues:", missing[:10])

if __name__ == "__main__":
    main()
