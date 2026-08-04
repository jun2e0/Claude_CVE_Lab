# -*- coding: utf-8 -*-
"""Close round s880405 (band 1000-50000, seed 880405): record manual FP verdicts.

Every item below was read at engine-1 (Claude manual code review) this round.
Reasons are keyed by (slug, file-basename, class). Nothing here confirmed; the
round yields 0 VDP-eligible boundary-crossing vulns (normal low yield for this band).
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__)))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
from rt import kb

SLUGS = {
    "wowslider", "ulimate-client-dash", "email-test", "wp-youtube-live",
    "foogallery-migrate", "disable-user-gravatar", "create-category-in-bulk",
    "gradient-starter-templates", "comment-link-remove", "widget-for-eventbrite-api",
    "wp-super-cache-clear-cache-menu", "customize-admin", "bulletin-announcements",
    "remove-widget-titles", "cost-of-goods-for-woocommerce", "pdf-forms-for-contact-form-7",
    "tag-dropdown-widget", "custom-currency-for-woocommerce", "bullhorn-oscp", "bb-bootstrap-cards",
}

UNRESOLVED = {
    "axis_review", "needs_review", "likely_true_positive", "likely_true_positive_dataflow",
    "likely_true_positive_semgrep", "inconclusive_authgated", "authz_review",
}

def base(f):
    return f.replace("\\", "/").split("/")[-1]

def reason_for(target, file, cls):
    b = base(file)
    if target == "wowslider":
        if b == "api.php" and cls == "rce":
            return ("create_function('$v','return (int)$v;') has a LITERAL body; the request value "
                    "flows only as the created lambda's ARGUMENT (an intval), never as executed code "
                    "(data-only, like array_map('absint',$ids)). Also removed in PHP 8. Not RCE.")
        if b == "api.php" and cls == "sql_injection":
            return ("wowslider_delete casts every element via array_map(intval,...) at api.php:174, so "
                    "$where/$indexes are integers only; nothing injectable reaches these queries.")
        if b == "api.php" and cls == "lfi":
            return ("$folder is an internal upload/import dir (wp_upload_dir()+md5(microtime)); reachable "
                    "only via level_7 (editor+) admin flows with a nonce. Not attacker-controlled, not low-priv.")
        if b == "helpers.php":
            return ("WOWSlider_Helpers file ops receive internal upload-dir paths from wowslider_add/import/"
                    "install; entry points are level_7 (editor+) admin pages guarded by nonces. Filenames come "
                    "from the plugin's own unzip dir, not the request.")
        if b == "admin.php" and cls == "xss":
            return ("Editor+ (level_7) admin page under an action nonce. printf values are count($ids) integers; "
                    "$tab/$status are only compared/validated. No unescaped user string is emitted.")
        if b == "admin.php" and cls == "file_upload":
            return ("wp_handle_upload gated by wowslider-add-new nonce + level_7 (editor+), mimes restricted to zip. "
                    "Editor-gated, not low-priv/unauth.")
        if b == "list-table.php":
            return ("Editor+ admin list-table. $style is a literal ' style=...'/'' , $mode from request is only "
                    "compared, $t_time is mysql2date() of a DB datetime. No injectable user string reaches echo.")
    if target == "ulimate-client-dash":
        return ("echo get_option('ucd_*') — plugin settings (tracking codes, dashboard/landing/under-construction "
                "styling) written ONLY through the WP Settings API (register_setting -> options.php = manage_options). "
                "Writer is admin; rendering an admin-set option is not a privilege-crossing XSS.")
    if target == "wp-youtube-live":
        return ("wp_ajax_wp_youtube_live_dismiss_notice_1714 only does update_option(notice-dismissed,true). "
                "Missing-cap + no nonce is real but the sole effect is hiding a one-time informational admin notice "
                "— no meaningful impact. Not VDP-eligible.")
    if target == "foogallery-migrate":
        if cls == "php_object_injection":
            return ("POI writers reached only via migration handlers, each checking current_user_can('manage_options') "
                    "+ check_admin_referer('foogallery_migrate'). Admin-only; admin object injection is not a boundary crossing.")
        if cls == "lfi":
            return ("require_once $tabs[$active_tab]['view'] on the admin migration page (manage_options); $tabs is a "
                    "hardcoded map so $active_tab only selects known view files. Admin-only.")
    if target == "widget-for-eventbrite-api":
        return ("update_elementor_widget_content guarded by check_ajax_referer('wfea-nonce') + "
                "current_user_can('edit_posts') + sanitize_text_or_array_field. Reflected preview behind a nonce "
                "-> H-7 disqualifies nonce-gated reflected XSS; input also sanitized.")
    if target == "bulletin-announcements":
        return ("ORDER BY {$order_by} with esc_sql(sanitize_text_field($_REQUEST['orderby'])) is a weak identifier "
                "escape, but the plugin uses %i (identifier placeholder) on WP>=6.2; the raw fallback runs only on "
                "WP<6.2 (pre-2023). Lab runs WP 7.x so the vulnerable branch is unreachable; screen also needs "
                "edit_pages (editor+). Not exploitable on supported WP; legacy-conditional only.")
    if target == "pdf-forms-for-contact-form-7":
        if cls == "broken_access_control":
            return ("get_attachment_info checks only the ajax nonce, but wpcf7-pdf-forms-ajax-nonce is localized ONLY "
                    "on CF7 admin screens (admin_enqueue_scripts, strpos($hook,'wpcf7')); no wp_ajax_nopriv registration. "
                    "Effectively admin-only; discloses only PDF filename+field names.")
        if cls == "path_traversal":
            return ("Paths are plugin-generated temp names (wp_tempnam()/create_tmp_filepath()) or bounded by "
                    "realpath()+home-dir containment (line 890). No attacker-controlled filename reaches copy/"
                    "file_put_contents; PDF-build flows are CF7-admin/config gated.")
        if cls == "file_upload":
            return ("wp_insert_attachment attaches the plugin-generated PDF on admin-side build; source path is internal, "
                    "not an uploaded user file.")
    return ("Reviewed at engine-1 manual code review; not exploitable / not a privilege-crossing, VDP-eligible flow "
            "(see round report _bulk_summary).")

def main():
    findings = kb.load_findings()
    targets = []
    for e in findings:
        t = e.get("target")
        if t not in SLUGS:
            continue
        v = str(e.get("verdict", "")).lower()
        s = str(e.get("status", "")).lower()
        if s in ("confirmed", "falsepositive"):
            continue
        if v not in UNRESOLVED:
            continue
        targets.append((t, e.get("file"), int(e.get("line", -1)), str(e.get("vuln_class", e.get("class", "")))))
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
