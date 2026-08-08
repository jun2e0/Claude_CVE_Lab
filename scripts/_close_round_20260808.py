#!/usr/bin/env python3
"""Close 20260808 round (band 1k-50k, seed 298036229).

Zero dynamically-confirmed findings. All 35 engine candidates were read to
conclusion in this session and are false positives for the per-(target,class)
reason below. Reasons are the engine-1 manual verdicts recorded this session.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_20260808.txt").read().split())

REASON = {
 ("bulk-edit-publish-date","xss"): "bulk_action_admin_notice reflects bepd_date only through date(get_option('date_format'), strtotime($_REQUEST['bepd_date'])) -> a formatted date string, and bepd_updated_count via intval; printf format is a translated literal. No raw HTML sink. The bulk handler itself relies on core edit.php check_admin_referer('bulk-posts'). FP.",

 ("cf7-to-zapier","file_upload"): "get_data_from_contact_form uses CF7's own WPCF7_Submission::uploaded_files() (CF7 validates the file field/type) and copies to a randomized path CFTZ_UPLOAD_DIR/<form_id>/bin2hex(random_bytes(16)); the URL is forwarded to the admin-configured webhook. No attacker-chosen filename/path, no executable upload, not an unauth arbitrary upload. FP.",

 ("opt-out-for-google-analytics","file_upload"): "Flagged in the bundled CSSTidy demo lib/csstidy/css_optimiser.php, which aborts with 'Access Denied' + exit unless a `.unlock_css_optimiser` file exists in the dir (absent by default) and is never included by the plugin. Not reachable. FP.",
 ("opt-out-for-google-analytics","header_injection"): "Same CSSTidy demo css_optimiser.php header() calls, gated behind the missing `.unlock_css_optimiser` file (unreachable); PHP header() rejects CRLF since 5.1.2. FP.",
 ("opt-out-for-google-analytics","php_object_injection"): "axis_review flags update_option loop (admin.class.php:509, inside save_menu_settings after wp_verify_nonce('gaoo-settings') + the manage_options-gated options page) and set_transient of plugin-computed booleans (utils.class.php:579). No unserialize of attacker data. FP.",
 ("opt-out-for-google-analytics","rce"): "extract($form_data) at admin.class.php:367 -- $form_data keys are the fixed filter_var_array spec / get_options_list set (all scalar, filtered); no variable-variables, no dynamic callable/include. Reached only via the manage_options settings page + nonce. Not RCE. FP.",
 ("opt-out-for-google-analytics","xss"): "head_script echoes tracking_code raw and ua_code into <script> -- both are admin-set by design (a GA snippet); ua_code passes validate_ua_code (UA-XXXXXX-Y / G-XXXXXXXXXX regex). Settings save is gated by wp_verify_nonce('gaoo-settings') + add_options_page(manage_options). CSSTidy demo echoes are htmlspecialchars(ENT_QUOTES)'d and unreachable. No low-priv write path -> at most admin self-XSS. FP.",

 ("wc-call-for-price","options_write"): "SaveAdminSettingsTrait update_option calls fire only via AdminFormSave::process_post_request, gated by wp_verify_nonce(NONCE_FIELD, ADMIN_FORM_NONCE_ACTION) && current_user_can('manage_options'); fixed option names, values sanitized (sanitize_text_field/url/file_name/absint/array_map). FP.",
 ("wc-call-for-price","php_object_injection"): "axis_review only -- the plugin contains no unserialize/maybe_unserialize; flagged lines are update_url(sanitize_url) / update_number(absint) writes. FP.",
 ("wc-call-for-price","xss"): "admin settings templates and Render::button_html escape every emitted value (esc_attr/esc_html/esc_js/esc_url); the stored settings are written only behind the nonce+manage_options gate. FP.",

 ("wp-secure-maintainance","xss"): "echo $color / wpsp-custom-css / description on the front-end maintenance splash are admin-set via the Settings API (register_setting + sanitize callback; saved through options.php which enforces manage_options). Stored self-XSS by an admin, no low-priv or unauth write path. FP.",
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
        if r in ("moved", "ok", "recorded") or r is True:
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
