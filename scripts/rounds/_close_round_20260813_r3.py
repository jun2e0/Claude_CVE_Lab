"""Round closer (2026-08-13 r3, band 1,000-50,000, seed 30028, session rule: Low->FP, report Med/High only).

One CONFIRMED finding this round: real-time-validation-for-gravity-forms reflected XSS (id 41029a2583167d9c,
line 69) - dynamically confirmed but DUPLICATE of CVE-2025-48329, recorded separately, NOT closed here.
Everything else read to FP/Low. Reasons are boundary-based, established by reading + (where relevant) dynamic.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

SLUGS = [s.strip() for s in
         Path("scripts/_slugs_20260813_r3.txt").read_text(encoding="utf-8").split() if s.strip()]

REASONS = {
    "nextgen-gallery-custom-fields": (
        "All hooks are admin-side: admin_menu (page cap manage_options) and NextGen management actions "
        "(ngg_update_gallery, ngg_manage_images_*, ngg_add_new_gallery_form). No wp_ajax_nopriv / REST / "
        "shortcode / frontend echo. The ~15 XSS rows are (a) inside a COMMENTED-OUT block (lines 753-812: "
        "$_GET['gid'] at :766, SQL at :779 - dead code, never executed), (b) reflections of $_GET['page'] "
        "into $filepath which WordPress admin routing locks to the exact registered menu slug (not "
        "attacker-controllable), or (c) $_GET['editname'/'editlink'/'edit'] used only in `== $id ? \"block\""
        ":\"none\"` comparisons; stored field values are output via esc_attr()/htmlspecialchars(). The real "
        "defect is SQLi in nggcf_save_pics (hooked to ngg_update_gallery): the POST array KEYS $pid/$fid "
        "and $galleryId are used unescaped in `WHERE fid='$fid' AND pid='$pid'` and INSERT (WP magic quotes "
        "slashes VALUES, not KEYS), and nggcf_get_field_list/$_GET['gid'] use $wpdb->escape. BUT the only "
        "trigger is NextGen's ngg_update_gallery flow, gated by NextGen's gallery-management capability "
        "(administrator by default) + NextGen's nonce -> administrator self-SQL, below the VDP bar. Would "
        "become Medium only if NextGen is configured to grant gallery management to a non-admin role."),
    "twitter-auto-publish": (
        "settings.php:232/258 echo $_SERVER['HTTP_HOST'] on the settings page (add_menu_page manage_options) "
        "- a Host header an attacker cannot inject into the admin's own request (not exploitable, CVSS Low). "
        "authorization.php / header.php / ajax-backlink.php all check wp_verify_nonce + current_user_can; "
        "metabox.php:299/309 output stored post-meta only in `== ? checked : ''` comparisons. Admin-gated."),
    "real-time-validation-for-gravity-forms": (
        "The CONFIRMED reflected XSS is recorded separately (class-lv-dashboard.php:69, id 41029a2583167d9c, "
        "DUPLICATE of CVE-2025-48329). The remaining rows are FP/Low: class-lv-dashboard.php:63 is the same "
        "$selected reflection as :69 (covered by the confirmed record, not a distinct bug); :71 include_once "
        "LV_ROOT.'admin/views/lv-tabs-'.$selected.'.phtml' is a path built from the same $_GET['tab'] but the "
        "'.phtml' suffix is appended (no null byte in PHP7+) and the whole page is manage_options-gated, so "
        "it is administrator-self LFI (admins already run code via the plugin/theme editor) - below the bar. "
        "public/includes/lv-all-ajax.php lv_dismiss_error is wp_ajax_ (authed, no nopriv): extract($_POST) "
        "then update_option('lv_error_dismiss_'.$id,'yes') - the 'RCE' flag is a false positive (extract "
        "leads only to a constrained update_option with a FIXED prefix and FIXED value 'yes'); the BAC is a "
        "logged-in user (no cap/nonce) creating junk autoload options under a fixed prefix - CVSS Low, A-type."),
    "woo-payrexx-gateway": (
        "payrexx_store_connect_settings (wp_ajax_) checks wp_verify_nonce('wc_payrexx_gateway_connect_button_"
        "nonce'), a token minted only on the WooCommerce payment-settings screen (manage_woocommerce), and "
        "writes $instance/$api_key through sanitize_text_field -> scalar strings, so the PHP_OBJECT_INJECTION "
        "rows (285/286) are false positives (no unserialize) and the BAC is nonce-gated to an admin-scoped "
        "token (A-type)."),
    "simple-download-counter": (
        "The readfile() rows (functions-core.php:375/432) serve a file whose path is derived from the stored "
        "download post's meta, looked up by $id = sanitize_key($_GET['sdc-download-api']) - the id is "
        "key-sanitized and the path is administrator-configured, not attacker-controlled, so no LFI/path "
        "traversal. Serving a configured local file is the plugin's intended function."),
    "multilingual-contact-form-7-with-polylang": (
        "MessagesTranslationManager.php:178 echoes add_query_arg([...], $_SERVER['REQUEST_URI']) into an href "
        "without esc_url - a REQUEST_URI reflected XSS, but REQUEST_URI reflects the raw (still percent-"
        "encoded) request target, so a browser-delivered payload appears encoded in the output and does not "
        "execute (unlike a named GET param). Admin-notice context on the CF7 form edit screen. CVSS Low. "
        "The delete action is check_admin_referer + intval($_GET['post'])-gated."),
}
DEFAULT = ("Entry-point-sweep-only target (engine8 surface 0.0). guard_sweep --unauth-only --sensitive "
           "reported no NO-GUARD entry point and no unguarded reach to a credential/hash/backup; targeted "
           "grep on the high-value categories (enable-virtual-card-upload=upload [upload_mimes filter only, "
           "no handler], paytr-taksit=payment) found no unauthenticated sink. block-for-mailchimp's nopriv "
           "mcbSubmit_Form_Data is nonce-gated and validates endpoint_url against "
           "^https://[a-z0-9]+\\.api\\.mailchimp\\.com/3\\.0/lists before wp_safe_remote_get (no SSRF; "
           "S-0x-annotated hardening). No candidate row was produced for this target.")

open_findings = [f for f in kb.load_findings() if f.get("target") in SLUGS
                 and f.get("verdict") != "confirmed"]
print("open findings to close:", len(open_findings))
moved = 0
for f in open_findings:
    tgt, fl, line = f.get("target"), f.get("file"), f.get("line")
    if fl is None or line is None:
        continue
    if kb.mark_manual_fp(tgt, fl, int(line), REASONS.get(tgt, DEFAULT)) == "moved":
        moved += 1
print("manual FPs moved:", moved)
