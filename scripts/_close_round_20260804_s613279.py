# -*- coding: utf-8 -*-
"""Close round s613279 (band 1000-50000, seed 613279): manual FP verdicts.

0 confirmed this round. Every candidate below was read at engine-1 and is a
false positive / not a privilege-crossing, VDP-eligible flow. Reasons keyed by
(slug, file-basename, class).
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
from rt import kb

SLUGS = {
    "wp-twitter-feeds", "no-captcha-recaptcha", "open-external-links-in-a-new-window",
    "custom-simple-rss", "easyindex", "clixtell-tracking-dynamic-phones",
    "turn-comments-off", "wp-fail2ban-redux", "wp-head-cleaner",
    "gosign-background-container", "scrollup-master", "aftership-woocommerce-tracking",
    "black-studio-touch-dropdown-menu", "gantry5", "continue-shopping-for-woocommerce",
    "disable-feeds-wp", "wp-better-permalinks", "order-export-and-more-for-woocommerce",
    "grids", "magic-content-box-lite",
}
UNRESOLVED = {
    "axis_review", "needs_review", "likely_true_positive", "likely_true_positive_dataflow",
    "likely_true_positive_semgrep", "inconclusive_authgated", "authz_review",
}


def base(f):
    return (f or "").replace("\\", "/").split("/")[-1]


def reason_for(t, f, cls):
    b = base(f)

    if t == "aftership-woocommerce-tracking":
        if cls == "file_upload":
            return ("wp_handle_upload with overrides mimes=array('csv'=>'text/csv'), test_type=true, behind "
                    "current_user_can('manage_woocommerce'); the wp_insert_attachment is the same admin CSV-import "
                    "flow. Whitelist (.csv) upload, Shop-Manager+ only. Not an unrestricted upload.")
        if cls == "lfi":
            return ("every entry (import_csv admin_init / import_order_tracking ajax / generate_log_ajax) is gated by "
                    "current_user_can('manage_woocommerce'); file_url is validated by validate_csv_file_path (must be "
                    "under uploads/, .csv, no ../, realpath within upload basedir) or the log path is realpath-checked "
                    "within AFTERSHIP_TRACKING_CACHE + check_admin_referer. The single un-revalidated reassignment "
                    "(line 310, file_url from POST) still requires the aftership_orders_tracking_import_action_nonce "
                    "AND manage_woocommerce, and the file is only fgetcsv-parsed for column headers -- contents are "
                    "never returned to the requester. No disclosure, no privilege boundary crossed.")
        if cls == "options_write":
            return ("REST create/edit_script_tag gated by wc_rest_check_manager_permissions('settings',...) "
                    "(Shop-Manager+ via WooCommerce REST auth); src is validated against a fixed TRUST_HOSTS whitelist "
                    "(aftership/automizely/postmen/returnscenter/...), so no arbitrary URL/script is stored. Not attacker-controlled.")

    if t == "easyindex":
        if cls == "broken_access_control" and b == "EasyIndex.php":
            return ("the only nopriv handler wp_ajax_nopriv_easyindexMore -> getMore references an UNDEFINED method "
                    "(getMore exists nowhere in the plugin) -> fatal error, not an exploitable flow. Every other ajax "
                    "action (saveImage/generateThumbs/updateCustomCSS/countTaxonomies/sendSupport) is registered INSIDE "
                    "initialiseAdmin(), which returns early unless current_user_can('manage_options') -> admin-only.")
        if cls == "broken_access_control" and b == "EasyIndexSettings.php":
            return ("updateTermThumb/resetSlugs are add_action'd inside initialiseAdmin() (manage_options gate). "
                    "Not registered for non-admins. Admin-only.")
        if cls == "php_object_injection" and b == "EasyIndexSettings.php":
            return ("update_option('EasyIndex', self::$instance) re-saves the plugin's OWN settings object built from "
                    "defaults + the stored option; no attacker-controlled serialized bytes enter, no gadget. Not POI.")
        if cls == "php_object_injection" and b == "EasyIndexThumbnail.php":
            return ("update_post_meta(..., 'easyindexSourceUrl', $source) where $source is a scalar image-URL/'none' "
                    "string reached only via the admin (manage_options) thumbnail-generation flow. Not attacker serialized data.")
        if cls == "ssrf":
            return ("wp_remote_post to a FIXED plugin URL (EasyIndex::$EasyIndexUrl.'/easyindexgenerate.php'), and only "
                    "in the if($settings->bgGeneration) branch which is force-disabled in the free version "
                    "(EasyIndexSettings sets bgGeneration=false). Dead branch + non-attacker URL. Not SSRF.")
        if cls == "xss":
            return ("EasyIndexIndexEdit::show() echoes the index-edit meta box template; the meta box is registered only "
                    "via loadPostAdmin/addMetaBox inside the manage_options gate, and $data is index settings. Admin-context.")

    if t == "no-captcha-recaptcha":
        if cls == "xss":
            return ("$site_key/$secrete_key/$error_message echoed unescaped into value=\"\" on the ncr-config page, which "
                    "is add_submenu_page(...,'manage_options',...) and saved by save_options() (check_admin_referer("
                    "'settings_nonce')). Both writer and sink are manage_options-only -> admin self-XSS, no boundary "
                    "crossed. (display_captcha also echoes the stored site_key/error_message on public forms, but the "
                    "only writer is the manage_options settings save, so injection still requires admin.)")
        if cls == "ssrf":
            return ("wp_remote_get to a hardcoded 'https://www.google.com/recaptcha/api/siteverify?secret=...'; only "
                    "$response and $remote_ip are appended as query-string params after the '?', so the host stays "
                    "google.com. Cannot be redirected to an internal host. Not SSRF.")
        if cls == "options_write":
            return ("update_option('ncr_options', $_POST['ncr_options']) behind check_admin_referer('settings_nonce') on "
                    "the manage_options settings page. Intended settings save; no privilege boundary crossed.")

    if t == "order-export-and-more-for-woocommerce":
        return ("the maybe_unserialize sinks are inside generate_meta_tab(), which has ZERO callers in the plugin (dead "
                "code): the tab renderer at lines 432/437/443 only dispatches settings/schedule/export tabs, and the "
                "variable-method AJAX router (order_ajax_call, line 100) calls $method on a JEMEXP_Data_Engine instance "
                "-- a different class that has no generate_meta_tab -- and is itself gated by "
                "check_ajax_referer('jemexp_saving_field') + current_user_can('manage_woocommerce'). Unreachable.")

    if t == "wp-twitter-feeds":
        if cls == "lfi" and b == "twitter_usr_validation.php":
            return ("file_get_contents on a fixed URL 'https://twitter.com/intent/user?screen_name='.sanitize_text_field"
                    "($_GET['screen_name']); the scheme+host+path prefix is constant and the input is only a query "
                    "param after the '?'. Cannot become a local file or a different host. Response body is not returned "
                    "(only 'Valid'/'Invalid screen name'). Not LFI, not SSRF.")
        if cls == "lfi" and b == "OAuth.php":
            return ("file_get_contents(self::$POST_INPUT) where POST_INPUT is 'php://input' -- standard OAuth request-body "
                    "parsing (a fixed stream), not a user-controlled path.")
        if cls == "php_object_injection":
            return ("update_option($backupName, $tweets) where $tweets is an array of scalar tweet fields fetched from "
                    "the Twitter API; no attacker-controlled serialized bytes, and the plugin contains no unserialize() "
                    "anywhere. Not POI.")

    if t == "gantry5":
        if cls == "broken_access_control":
            return ("wp_ajax_nopriv_particle -> ajax_particle is the framework's intended public particle/widget "
                    "renderer; format/outline/id are all sanitize_key'd (no traversal into the outline/layout load), and "
                    "it can only render particles that already exist in the active theme's configured layout. No option/"
                    "file write, no privileged-data read. Public-by-design, not a boundary bug.")
        if cls == "php_object_injection":
            return ("update_option('gantry5_plugin', (array)get_option('gantry5_plugin') + $defaults) merges the plugin's "
                    "own stored config with a fixed defaults array; no attacker serialized input, no gadget. Not POI.")

    if t == "wp-better-permalinks":
        return ("wp_ajax_wbp_notice -> hideAdminNotice writes wbp_notice_hidden to a strtotime() timestamp (+1 month or "
                "+10 years); missing nonce+cap, but the only effect is hiding a cosmetic 'thanks' admin notice on "
                "index.php. Trivial impact, not VDP-eligible.")

    return "Reviewed at engine-1; not a privilege-crossing, VDP-eligible flow (see round report)."


def main():
    findings = kb.load_findings()
    targets = []
    for e in findings:
        if e.get("target") not in SLUGS:
            continue
        s = str(e.get("status", "")).lower()
        v = str(e.get("verdict", "")).lower()
        if s in ("confirmed", "falsepositive"):
            continue
        if v not in UNRESOLVED:
            continue
        targets.append((e.get("target"), e.get("file"), int(e.get("line", -1)),
                        str(e.get("vuln_class", e.get("class", "")))))
    moved = skipped = 0
    for (t, f, ln, cls) in targets:
        r = kb.mark_manual_fp(t, f, ln, reason_for(t, f, cls))
        if r == "moved":
            moved += 1
        else:
            skipped += 1
            print(f"  [{r}] {t} {f}:{ln} [{cls}]")
    print(f"\nclosed: moved={moved} skipped={skipped} (of {len(targets)})")


if __name__ == "__main__":
    main()
