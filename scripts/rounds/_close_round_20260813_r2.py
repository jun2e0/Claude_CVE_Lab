"""Round closer (2026-08-13 r2, band 1,000-50,000, seed 30027, session rule: Low->FP, report Med/High only).

No confirmed findings.  manage-user-columns' unauth SQLi was dynamically DISPROVEN (magic quotes escapes
the only quote in the single-quoted LIKE; injection payloads returned 0 rows over admin-ajax with no
cookie).  All other candidates read to FP/Low.  Reasons are boundary-based, established by reading.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)

from rt import kb

SLUGS = [s.strip() for s in
         Path("scripts/_slugs_20260813_r2.txt").read_text(encoding="utf-8").split() if s.strip()]

REASONS = {
    "manage-user-columns": (
        "Unauth AJAX dpk_muc_umeta_search (wp_ajax_nopriv, ajax-functions.php:9) builds "
        "\"...usermeta WHERE meta_key LIKE '%\".$q.\"%'...\" where $q = sanitize_text_field($_POST['q']) "
        "WITHOUT wp_unslash.  WordPress wp_magic_quotes() has already slashed $_POST and "
        "sanitize_text_field does not strip slashes, so a single quote arrives as \\' inside the "
        "single-quoted LIKE context (utf8mb4, no charset trick) and cannot break out - the exact "
        "'no wp_unslash => magic quotes intact => safe' discriminator.  DYNAMICALLY CONFIRMED in the "
        "Docker lab: control q=meta returned a meta_key row over admin-ajax with NO cookie, while "
        "q=' UNION SELECT user_pass FROM wp_users-- - and q=%' UNION SELECT user_login ... # both "
        "returned an EMPTY body (0 rows, quote escaped).  Residual: the endpoint discloses usermeta "
        "KEY NAMES (not values) to unauthenticated callers - CVSS Low info disclosure; $q is not "
        "echoed and results are esc_html'd so no XSS.  Admin actions (save_muc_def/col, delt_col) are "
        "all manage_options + wp_verify_nonce."),
    "if-so-geolocation": (
        "log_geo_request() (geo-request-log-service.class.php:107/117) fopen/fwrite to a FIXED path "
        "$this->log_location = $upload_dir.$log_file_name (or the plugin logs/ dir) - neither the path "
        "nor the filename is attacker-controlled, so the path_traversal (fwrite) and file_upload "
        "(fopen NO-EXT-CHECK) axis rows are false positives; only the log CONTENT carries UA/URL "
        "(at most log-line forging via header newlines, CVSS Low).  The read side "
        "(find_ip_occurences/process_log) is the admin geo-analysis tool page."),
    "simple-myisam-to-innodb": (
        "SQLi \"ALTER TABLE $table ENGINE=INNODB\" (:88) with raw $_POST['tables'] is reachable only "
        "after check_admin_referer('SMTI_submit','SMTI_nonce') (which wp_nonce_ays-dies on an invalid "
        "nonce) on a menu page registered with 'manage_options' (:44) - an administrator injecting into "
        "their own ALTER TABLE, who already holds full DB access; no privilege boundary crossed.  The "
        "XSS (:102, echo of $_SERVER['PHP_SELF'].$_SERVER['QUERY_STRING'] into window.location) is an "
        "admin-page reflected sink whose only trigger path is a form POST gated by the same nonce "
        "(CSRF-blocked), so it needs the admin to self-navigate a crafted PHP_SELF and submit - "
        "CVSS Low."),
    "bulk-images-to-posts": (
        "bip-dropzone.php upload is gated by wp_verify_nonce($_POST['bip_upload_nonce'],'bip_upload') "
        "and is included only from bip_upload_page, a menu page registered with 'manage_options' "
        "(bulk-images-to-posts.php:72,168); the upload itself goes through media_handle_upload(), which "
        "enforces WordPress' allowed-MIME check (no PHP).  The axis NO-EXT-CHECK/NO-CAP flag is wrong on "
        "both counts - admin-only, nonce'd, WP-media-validated image upload."),
    "product-specifications": (
        "wp_ajax_dwspecs_import_data (ImportDataAjaxHandler) verifies nonce dwspecs_nonce_import "
        "(minted on the Import/Export page, cap edit_pages) and file_get_contents reads "
        "$_FILES['file']['tmp_name'] - the PHP upload temp path, not an attacker-chosen path, so the "
        "'LFI' is just reading the uploaded JSON, not path traversal.  importPluginData writes via "
        "wp_insert_post / wp_insert_term / $wpdb->prepare (core-sanitized) and only creates specs-table "
        "posts and spec-group/spec-attr terms - all within an Editor's (edit_pages) existing "
        "capability, no boundary crossed."),
    "disclaimer-popup": (
        "All 9 candidates live under assets/meta-box/ - the bundled Meta Box (rwmb) framework, not the "
        "plugin's own code.  The three nopriv AJAX handlers (rwmb_get_posts/terms/users) are "
        "check_ajax_referer-gated on the 'rwmb-ajax' nonce, which Meta Box localizes only on admin edit "
        "screens, so an unauthenticated caller lacks it and is rejected; the file.php upload-field and "
        "Updater/Notification rows are framework internals gated the same way.  Any genuine defect here "
        "would be a Meta Box CVE, not a disclaimer-popup finding; nothing in the plugin's own code "
        "reaches these unguarded."),
}
DEFAULT = ("Entry-point-sweep-only target (engine8 surface 0.0).  guard_sweep --unauth-only --sensitive "
           "reported no NO-GUARD entry point and no unguarded reach to a credential/hash/backup; targeted "
           "grep on the high-value categories (wp-upload-size=upload, affiliatewp-allowed-products / "
           "woocommerce-all-currencies=commerce) found no unauthenticated AJAX/REST/nopriv/upload sink - "
           "only admin-settings update_option and activation-time version writes.  No engine produced a "
           "candidate row for this target.")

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
