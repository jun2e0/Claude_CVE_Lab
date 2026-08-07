#!/usr/bin/env python3
"""Close 20260807 round (band 1k-50k, seed 203103811).

One dynamically-confirmed finding: post-type-x ic_assign_listing missing-authz
(record e1153fc16f7bbf18; sink-line sibling 657f1ca7c84e618b). Everything else
was read to conclusion and is a false positive for the per-(target,class) reason
below. Reasons are the engine-1 manual verdicts recorded in this session.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_20260807_185125.txt").read().split())

# sink-line sibling of the confirmed finding (same ic_assign_listing handler)
SIBLING_CONFIRM = "657f1ca7c84e618b"

# per (target, class) FP reason from manual review. Applied to every remaining candidate.
REASON = {
 ("wppizza","xss"): "wppizza mature/hardened: order userdata sanitized via wppizza_sanitize_post_vars_recursive (htmlentities ENT_QUOTES + wp_kses($,array())); admin ajax (admin-delete/view/change-status/order-history) gated by wp_verify_nonce + is_user_logged_in + cap wppizza_cap_orderhistory/_delete_order; other echoes render fixed/escaped strings. Not exploitable.",
 ("wppizza","deserialize"): "maybe_unserialize on server-side order meta/session data written by the plugin itself (order_ini), not attacker-controlled; admin order views gated. FP.",
 ("wppizza","file_upload"): "import/tools upload paths run inside admin settings pages gated by manage_options; not unauth. FP.",
 ("wppizza","rce"): "flagged sinks live in admin-gated tools/templates (manage_options); no attacker-controlled callable/include. FP.",
 ("wppizza","sql_injection"): "get_orders() casts every query arg (order_id->abs(int), email->sanitize_text_field, hash->sanitize_key, order_id_in->array_map intval); reorder id is validate_alpha_only([a-zA-Z0-9_-]). No injectable metacharacter. FP.",
 ("wppizza","sqli"): "same as sql_injection: get_orders args are int/sanitize_key; no quotes reachable. FP.",
 ("wppizza","ssrf"): "wp_remote_* targets fixed vendor hosts; destination not attacker-controlled. FP.",
 ("wppizza","open_redirect"): "set_pickup_by_get redirects to htmlspecialchars(current-url minus a get var) on the SAME host (HTTP_HOST); not attacker-controlled destination. Low/FP.",
 ("wppizza","header_injection"): "set_pickup_by_get Location built from current URL; PHP header() rejects CRLF since 5.1.2; value htmlspecialchars'd. FP.",
 ("wppizza","options_write"): "admin settings save gated by check_admin_referer + manage_options; fixed option names. FP.",

 ("post-type-x","broken_access_control"): "post-type-x: except ic_assign_listing (CONFIRMED e1153fc16f7bbf18), the other authed-ajax handlers are either input-sanitized (ic_self_submit query vars via ic_sanitize=sanitize_text_field into WP_Query, post_status forced), no-op for unauth (ic_user_hide_content returns early when get_current_user_id()==0), or nonce-gated writes of low-impact flags (hide notices/messages/tooltips). Reviewed to conclusion.",
 ("post-type-x","options_write"): "save_wizard/save_settings/save_implecode_tools/theme-integration writes are gated by wp_verify_nonce('ic-ajax-nonce'/'ic-ajax-nonce') + current_user_can('manage_product_settings'); extensions license write requires is_license_key_prevalidated + a valid remote implecode.com response; activation writes run in activation/admin context. FP.",
 ("post-type-x","php_object_injection"): "axis_review flags on maybe_unserialize of plugin-stored options/term meta (trusted, plugin-written), not attacker-controlled request data. FP.",
 ("post-type-x","xss"): "echo ic_get_to_hidden_field($_GET,...) escapes BOTH value and name via esc_attr(ic_sanitize()) internally (functions.php:1185); other util/widget echoes render fixed or esc_attr'd data. Regex saw echo($_GET) but helper sanitizes. FP.",
 ("post-type-x","rce"): "product-filter.php:374 call_user_func($this->sanitization, $_GET[...]) — the CALLBACK ($this->sanitization) is a fixed sanitizer set in the filter class; only the DATA argument is tainted. Not attacker-controlled callable. FP.",
 ("post-type-x","ssrf"): "extensions.php:833 wp_remote_get to fixed host https://implecode.com/?... ; only query params (slug/license_key) are user-influenced, host fixed. FP.",
 ("post-type-x","deserialize"): "extensions.php:843 maybe_unserialize of the license_active_plugins option (plugin-written, trusted); reached only after license prevalidation + remote OK. FP.",
 ("post-type-x","file_upload"): "csv.php import validates ext via wp_check_filetype and requires ext=='csv'; runs inside product-settings admin page (manage_product_settings). No executable upload, not unauth. FP.",
 ("post-type-x","plugin_install"): "extensions.php:765 install_plugin guarded by capability + nonce (inconclusive_authgated); admin-only by design. FP.",

 ("image-map-hotspots","xss"): "shortcode id is (int)-cast; shortcode.php + settings echo admin-stored map data (main_image/styledata) created only via manage_options/edit_others_pages pages -> self-XSS, no low-priv write path. FP.",
 ("image-map-hotspots","sqli"): "map lookups use (int)-cast ids from admin-created data; admin-gated. FP.",
 ("image-map-hotspots","auth_bypass"): "wp_ajax_myplugin_send_feedback is authed-only (no nopriv), inputs sanitize_text_field/sanitize_textarea_field, posts to fixed vendor host. FP.",
 ("image-map-hotspots","file_upload"): "import/export runs on admin pages gated by imh_6310_get_user_roles capability. FP.",
 ("image-map-hotspots","ssrf"): "feedback handler wp_remote_post to fixed host demo.tcsesoft.com; destination not attacker-controlled. FP.",

 ("hbagency","options_write"): "save_settings/save_placements/register/reload check distinct nonces that are emitted ONLY on the manage_options-gated admin page (wp_nonce_field in admin_main_settings.php); subscribers cannot obtain them. Writes fixed option shapes / trusted vendor data. FP.",
 ("hbagency","xss"): "admin-gated handlers; adsTxt() echoes esc_html'd content of the plugin's own hb_ads.txt; shortcode renders vendor ad markup. FP.",

 ("pods-gravity-forms","broken_access_control"): "gf_save_for_later stores/reads data in the caller's OWN cookie or OWN user meta (keyed by current user), no shared server storage and no guessable cross-user key -> no IDOR. The nopriv redirect param is a separate low-severity open-redirect candidate (documented in round report); requires Pods+Gravity Forms active. Reviewed to conclusion.",
 ("pods-gravity-forms","deserialize"): "GF entry/meta values are plugin/GF-written; reached via admin-configured field mapping. FP.",
 ("pods-gravity-forms","file_upload"): "GF file handling delegated to Gravity Forms core; mapping runs in configured submission flow. FP.",
 ("pods-gravity-forms","rce"): "no attacker-controlled callable/include; GF lifecycle hooks operate on mapped, sanitized field values. FP.",

 ("bangladeshi-payment-gateways","broken_access_control"): "manual/offline gateways: process_payment marks order 'on-hold' pending admin verification; customer trans_id/number are sanitize_text_field/numeric-validated order meta. No auto-complete, no payment bypass. FP.",
 ("bangladeshi-payment-gateways","php_object_injection"): "flags are in bundled vendor libs (mpdf/appsero/guzzle) or trusted stored settings; not attacker-controlled unserialize. FP.",

 ("the-moneytizer","ssrf"): "wp_remote_* target fixed vendor host themoneytizer.com using stored (admin-set) site_id/user_id; destination not attacker-controlled. FP.",
 ("the-moneytizer","xss"): "every ajax handler across core_ajax/core_cmp/core_lazy_loading/core_statistics checks wp_verify_nonce + current_user_can('manage_options'); output/file-writes admin-only. FP.",

 ("bcm-duplicate-menu","sql_injection"): "$menu_item->ID in the postmeta query is a DB-sourced int from wp_get_nav_menu_items(intval($_GET['duplicate'])); not user-injectable. FP.",
 ("bcm-duplicate-menu","xss"): "$_GET['menu'] is only used in a numeric condition and is NOT echoed; the echoed href uses $current_menu (get_user_option int). Runs only on the edit_theme_options-gated nav-menus screen. FP.",

 ("custom-emails-for-woocommerce","php_object_injection"): "no nopriv/unauth entry; email templates + shortcodes are admin-configured; flagged unserialize is on trusted stored settings. FP.",

 ("plerdy-heatmap","xss"): "plerdy_tracking_script/abtracking_script are registered via the Settings API (register_setting -> options.php requires manage_options); front-end echo is the by-design admin-set tracking snippet. FP.",

 ("recaptcha-in-wp-comments-form","xss"): "nopriv griwpc_verify_reCAPTCHA sends $_POST['resp'] to the fixed Google siteverify URL and returns json_encode()'d result; REMOTE_ADDR only, no HTML sink. FP.",

 ("wps-child-theme-generator","file_upload"): "create_child_theme runs only inside add_management_page('manage_options') callback + nonce; user input goes to style.css (CSS, not executed) and esc_attr'd headers; functions.php is a fixed template. Admin-only by design. FP.",
 ("wps-child-theme-generator","path_traversal"): "new theme dir = get_theme_root().'/'.strtolower(sanitized title/parent).'-child'; runs manage_options-only; no traversal into arbitrary path with executable content. FP.",
 ("wps-child-theme-generator","rce"): "generated functions.php content is a fixed enqueue template + fixed option snippets; no user input concatenated into executed PHP; admin-only. FP.",
}

def main():
    # 1) confirm the sink-line sibling of ic_assign_listing (same real vuln)
    sib = kb._read_record(kb.FINDINGS_DIR, SIBLING_CONFIRM)
    if sib and str(sib.get("status","")).lower() != "confirmed":
        kb.apply_dynamic(SIBLING_CONFIRM, {
            "verdict": "confirmed",
            "class": "broken_access_control",
            "method": "same handler as e1153fc16f7bbf18 (sink line: update_option product_archive*)",
            "evidence": "This is the update_option sink line of the SAME ic_assign_listing handler confirmed under e1153fc16f7bbf18 (subscriber wrote product_archive/product_archive_page_id with no nonce/no cap, HTTP 200). One logical vulnerability, two KB rows (registration + sink).",
            "escalation_attempted": True,
            "escalation": "See e1153fc16f7bbf18: no escalation beyond settings/integrity tampering + CSRF.",
            "severity": "low",
        })
        print("confirmed sibling", SIBLING_CONFIRM)

    # 2) FP-close every remaining candidate for this round's slugs
    closed, skipped, missing = 0, [], []
    for e in list(kb.load_findings()):
        if e.get("target") not in SLUGS:
            continue
        if str(e.get("status","")).lower() != "candidate":
            continue
        if e.get("id") in (SIBLING_CONFIRM,):
            continue
        key = (e.get("target"), e.get("vuln_class"))
        reason = REASON.get(key)
        if not reason:
            skipped.append(key)
            continue
        r = kb.mark_manual_fp(e.get("target"), e.get("file"), int(e.get("line", -1)), reason)
        if r in ("moved", "ok", "recorded") or r is True:
            closed += 1
        else:
            # mark_manual_fp returns the failed-record id on success in this codebase
            if isinstance(r, str) and r not in ("not_found","refused_confirmed"):
                closed += 1
            else:
                missing.append((e.get("id"), e.get("file"), e.get("line"), r))
    print("closed:", closed)
    if skipped:
        from collections import Counter
        print("NO-REASON (left open):", Counter(skipped))
    if missing:
        print("mark issues:", missing[:10])

if __name__ == "__main__":
    main()
