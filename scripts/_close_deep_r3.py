#!/usr/bin/env python3
"""Close deep-series round 3 (band 10k-100k, seed 30013).

Zero submittable / zero dynamically-confirmed. Deep pass incl. n-day checks on two
plugins with famous historical CVEs (crelly-slider unauth upload; google-maps-easy) --
both patched -- plus a qode 'RCE via extract' template helper, an elastic-email POI set,
a core-rollback request->transient path, and an unauth visitor-counter SQL write.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_deep_r3.txt").read().split())

REASON = {
 # ── crelly-slider 1.4.7 (historical CVE-2018-16283 unauth upload) ─────
 ("crelly-slider","content_delete"): "crellyslider_deleteSlider_callback (and every crellyslider_* AJAX handler) begins with current_user_can(CS_MIN_CAPABILITY) where CS_MIN_CAPABILITY='manage_options' (crellyslider.php:22) + wp_verify_nonce. The famous unauth arbitrary-upload CVE-2018-16283 is patched: import/delete are all admin-gated now. FP.",
 ("crelly-slider","xss"): "The slider import/export data is written/read only through the manage_options+nonce handlers; the zip import validates every entry's extension against an image allowlist BEFORE extractTo() (a .php entry dies). SVG-in-allowlist / zip-slip are reachable only by an administrator (who can already run PHP), so no privilege boundary is crossed. FP.",

 # ── google-maps-easy 1.14.2 ───────────────────────────────────────────
 ("google-maps-easy","file_upload"): "fileuploaderGmp::upload() calls wp_handle_upload($file, ['test_form'=>false]) -- test_type is NOT disabled, so WP's default mime/extension whitelist rejects .php. More importantly the CSV import that drives it is dispatched by frame.php only after checkPermissions(): the csv controller's getPermissions() requires GMP_USERLEVELS=>[GMP_ADMIN=>['import',...]] and getNoncedMethods() includes 'import', so a non-admin request fails checkPermissions and the wp_ajax(_nopriv) handler is never even registered. The 'NO-CAP' axis flag misses this framework-level permission gate (loader-registration blind spot). Admin-only, image-only. FP.",

 # ── qode-essential-addons 1.6.7 ───────────────────────────────────────
 ("qode-essential-addons","privilege_escalation"): "wp_insert_user in the bundled WordPress Importer runs only via the demo-import AJAX flow, gated by current_user_can('edit_theme_options') + check_ajax_referer (framework-import-plugins.php:117-120, admin-page-import.php:145/199) and the importer's own current_user_can('unfiltered_upload') check. Standard admin demo import. FP.",
 ("qode-essential-addons","rce"): "helper.php:166 extract($params, EXTR_SKIP) populates local vars for an included TEMPLATE file; $params is the widget's configured attribute array (admin/Elementor settings), not request input, and EXTR_SKIP won't overwrite existing vars. No dynamic callable/variable-variable from request. FP.",
 ("qode-essential-addons","xss"): "helper.php:21 echoes the rendered output of qode_essential_addons_framework_get_template_part(); templates escape their own emitted values and receive admin/widget-config params. The other echoes are admin option/widget renders. No low-priv/unauth write path. FP.",
 ("qode-essential-addons","ssrf"): "admin-notice class :82 wp_remote_* is an authed admin-context call to the vendor's own notice/promo feed (entry=authed). Not attacker-URL-controlled. FP.",
 ("qode-essential-addons","broken_access_control"): "add_custom_sidebar/delete_custom_sidebar are part of the qode admin framework whose AJAX actions are wrapped with current_user_can('edit_theme_options') + check_ajax_referer('qode_essential_addons_framework_ajax_save_nonce') (framework-options-admin.php:135-167); the authz engine saw only the nonce and missed the framework cap wrapper. Admin-gated. FP.",

 # ── elastic-email-sender 1.2.22 ───────────────────────────────────────
 ("elastic-email-sender","php_object_injection"): "The plugin contains no unserialize/maybe_unserialize of attacker input; the 4 axis flags are update_option/get_option round-trips of the ee_config_* / ee_from_email options (WP serializes/unserializes these itself). The AJAX handlers (sender_send_test, clean_error_log) are wp_ajax only (no nopriv). No injectable serialized object. FP.",

 # ── core-rollback 1.4.3 ───────────────────────────────────────────────
 ("core-rollback","php_object_injection"): "Settings.php:202 set_site_transient('_core_rollback', $_POST['versions']) is guarded by wp_verify_nonce($_POST['_wpnonce'],'rollback_settings-options') (the Settings-API nonce minted only on the admin rollback page); set/get_site_transient re-serialize the value, so a raw serialized-object payload cannot survive the round-trip, and the actual rollback runs on update-core.php (update_core cap). No POI, admin-gated. FP.",

 # ── fv-top-level-cats 1.9.1 ───────────────────────────────────────────
 ("fv-top-level-cats","options_write"): "update_option('fv_top_level_cats',$options) is inside options_panel(), which starts with check_admin_referer('fv_top_level_cats') and is the admin settings page callback (menu cap). Admin-gated. FP.",
 ("fv-top-level-cats","xss"): "The flagged echoes are the 'Settings saved' form re-render of admin-selected category IDs on the check_admin_referer-gated options_panel() settings page. Admin self-XSS at most. FP.",

 # ── wps-visitor-counter 1.4.9 ─────────────────────────────────────────
 ("wps-visitor-counter","broken_access_control"): "wps_count_page_visit (nopriv, public visitor counter, check_ajax_referer('wps-nonce')) performs a single INSERT ... ON DUPLICATE KEY UPDATE fully parameterized with $wpdb->prepare (%s/%d; table name is the WPS_VC_TABLE_NAME constant). The only unauth-influenced value is the IP (%s-bound). No SQLi; unauth increment of a view counter is by design (at most stat inflation). Not submittable. FP.",

 # ── disable-cart-fragments 2.4.1 ──────────────────────────────────────
 ("disable-cart-fragments","xss"): "DCF_Notice_Manager.php:55 echoes an admin-notice string in admin context (custom-engine-only flag, not corroborated by semgrep/dataflow); the notice content is plugin-controlled. No low-priv/unauth tainted flow. FP.",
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
