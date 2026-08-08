#!/usr/bin/env python3
"""Close 20260808 round 2 (band 1k-50k, seed 2128625624).

Zero submittable findings. All 87 engine candidates read to conclusion this
session -> false positive for the per-(target,class) reason below. One genuine
code defect (wp-vertical-image-slider custom_link SQLi) is admin-only + nonce-
gated => not a crossable security boundary => not submittable (documented).
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_20260808_r2.txt").read().split())

REASON = {
 # botblocker-security: ~60 AJAX handlers all check_ajax_referer('botblocker_nonce') + current_user_can(BotBlockerMultisite::canManage()); wizard 12/12 same; download handlers use per-token nonce + cap.
 ("botblocker-security","broken_access_control"): "Every AJAX handler across the plugin verifies check_ajax_referer('botblocker_nonce','nonce') + current_user_can(BotBlockerMultisite::canManage()); the one nonce-without-cap (importList) is a PRIVATE helper reached only via handleImport{Whitelist,Blacklist} which both cap-check first; the single nopriv handler (bbcs_botblocker_check) only runs the visitor pipeline behind a nonce. FP.",
 ("botblocker-security","lfi"): "Debug-log download reads a FIXED path (WP_CONTENT_DIR.'/debug.log') and backup download readfile()s a plugin-generated zip, both behind a per-token wp_verify_nonce('bbcs_debug_log_'/'bbcs_download_backup_'.$token) + current_user_can(canManage()); no request-controlled path component. FP.",
 ("botblocker-security","php_object_injection"): "axis flags maybe_unserialize/get_option of the plugin's own stored rules/settings (trusted, plugin-written), not attacker request data; all admin+nonce gated. FP.",
 ("botblocker-security","rce"): "no attacker-controlled callable/include; flagged sinks are admin+nonce gated maintenance ops. FP.",
 ("botblocker-security","options_write"): "settings writes gated by botblocker_nonce + canManage(); fixed option keys. FP.",

 # content-blocks-builder
 ("content-blocks-builder","lfi"): "The unauth (__return_true) library REST routes are proxies that wp_remote_get() a FIXED vendor host (get_library_url() = 'https://boldpatterns.net' or the wp-config CBB_LIBRARY_URL constant) and return public block/pattern designs; no local file inclusion and destination not attacker-controlled (no SSRF). copyPost REST is permission_callback => current_user_can('edit_post',$id). FP.",

 # mx-time-zone-clocks
 ("mx-time-zone-clocks","broken_access_control"): "The two OPEN wp_ajax handlers are admin-notice dismissals (ajax_*_notice_viewed) that only set a 'viewed' user/option flag; trivial impact even without a cap check, no sensitive object. FP.",
 ("mx-time-zone-clocks","php_object_injection"): "maybe_unserialize/get_option on the plugin's own stored clock settings (trusted). FP.",

 # ocean-stick-anything (display plugin, 0 entry points)
 ("ocean-stick-anything","options_write"): "settings saved via admin settings page (manage_options) + Settings API; no unauth/low-priv write path. FP.",
 ("ocean-stick-anything","php_object_injection"): "flagged on trusted stored option read; no attacker-controlled unserialize. FP.",

 # updater (BestWebSoft bws_menu framework)
 ("updater","broken_access_control"): "All menu pages add_menu_page/add_submenu_page with 'manage_options'; update actions run inside those pages; the two BWS ajax handlers (request_feature/uninstall_reason) check bws_ajax_nonce and only submit feedback. FP.",
 ("updater","deserialize"): "maybe_unserialize of the plugin's own pdtr_options / bws options (trusted, plugin-written). FP.",
 ("updater","ssrf"): "outbound wp_remote_* target fixed hosts (wordpress.org update API / BestWebSoft) using stored admin options; destination not attacker-controlled. FP.",

 # wc-cart-pdf
 ("wc-cart-pdf","file_upload"): "The nopriv modal_form_save verifies wp_verify_nonce(...,'wc_cart_pdf_modal') and only captures the guest's own billing email into their session; no file is written from the request. The PDF flow attaches a server-generated file only. FP.",
 ("wc-cart-pdf","file_delete"): "unlink() targets a just-created temp PDF at get_temp_dir().'WC_Cart-'.date.bin2hex(random_bytes(5)).'.pdf' (random, plugin-generated); no request-controlled path. FP.",
 ("wc-cart-pdf","header_injection"): "PDF download filename is 'WC_Cart-'.gmdate.bin2hex(random_bytes(5)).'.pdf' (no user input); mPDF sets Content-Disposition from that fixed pattern. FP.",
 ("wc-cart-pdf","lfi"): "template loads use wc_locate_template() with FIXED names (cart-table.php/pdf-styles.php/modal-capture.php); no request-controlled include path. Other file ops live in the bundled mPDF library internals. FP.",
 ("wc-cart-pdf","path_traversal"): "process_download is nonce-gated ('cart-pdf') and renders only the caller's OWN cart via fixed templates; bundled mPDF temp/cache paths are library-internal, not request-driven. FP.",

 # wp-shopify
 ("wp-shopify","ssrf"): "graphql curl URL host = get_option('wpsy_db_data')['wpsy_url'] (the admin-configured Shopify store domain), not request-controlled; by-design outbound to the store owner's own Shopify. FP.",

 # wp-vertical-image-slider -- real defect but admin-only + nonce => not a crossable boundary
 ("wp-vertical-image-slider","sql_injection"): "The custom_link INSERT (line 1523) interpolates $imageurl=esc_url_raw($_POST['imageurl']) (db-context, so a single quote survives) => genuine SQLi, BUT reachable only with the vts_vertical_thumbnail_slider_add_image capability, which a user_has_cap filter and activation add_cap grant ONLY to 'administrator', AND the handler is behind check_admin_referer('action_image_add_edit'). Admin-only + nonce = not a privilege-boundary crossing (admins already own the DB). Not submittable; documented as a code-quality defect. FP for BAC purposes.",
 ("wp-vertical-image-slider","sqli"): "same as sql_injection: custom_link SQLi is administrator-only (vts_ caps are admin-only via user_has_cap filter) + nonce-gated; id-based queries are intval/(int)-cast. Not a crossable boundary. FP.",
 ("wp-vertical-image-slider","xss"): "settings templates and Render escape output; stored values are written only behind the admin-only vts_ caps + check_admin_referer. Self-XSS at most. FP.",

 # yith-pre-order-for-woocommerce (+ shared plugin-fw)
 ("yith-pre-order-for-woocommerce","broken_access_control"): "The plugin-fw nopriv json_search_orders lacks an explicit cap check but its only gate, check_ajax_referer('search-posts'), uses a nonce created (class-yit-assets.php:287) and localized ONLY on admin_enqueue_scripts (admin context); unauth/subscriber users cannot obtain it, so the handler is not reachable by a lower privilege. json_search_posts additionally filters per-post via current_user_can('read_post'). Defense-in-depth gap, not exploitable. FP.",
 ("yith-pre-order-for-woocommerce","lfi"): "no request-controlled include; template loads use fixed YITH framework paths. FP.",
 ("yith-pre-order-for-woocommerce","php_object_injection"): "maybe_unserialize of plugin/WC-stored meta and options (trusted); product meta saved behind woocommerce_save_data nonce + product edit cap. FP.",
 ("yith-pre-order-for-woocommerce","rce"): "no attacker-controlled callable/include; product-meta save runs on woocommerce_process_product_meta (edit product cap). FP.",
 ("yith-pre-order-for-woocommerce","xss"): "product pre-order meta echoed on admin edit screens / front-end product with WC/esc_* escaping; writes gated by woocommerce_save_data nonce + product edit cap. FP.",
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
            skipped.append(key)
            continue
        r = kb.mark_manual_fp(e.get("target"), e.get("file"), int(e.get("line", -1)), reason)
        if r in ("moved","ok","recorded") or r is True:
            closed += 1
        elif isinstance(r, str) and r not in ("not_found","refused_confirmed"):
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
