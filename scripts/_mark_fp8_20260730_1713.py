"""Eighth manual-FP batch — wpdiscuz 7.6.61 and the rest of customer-reviews-woocommerce 5.115.0.

Both plugins have large UNAUTHENTICATED surfaces by design (comments; product reviews), which is
exactly where this round expected to find something. Each nopriv handler was opened and the guard
that closes it is named below.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

# ---------------------------------------------------------------- wpdiscuz ----
W = "wpdiscuz"

WPD_NOPRIV = (
    "wpDiscuz registers a large wp_ajax_nopriv_ surface because it IS a public comment system - "
    "loading, sorting, posting and voting on comments by visitors is the product. The two handlers "
    "in that set that could actually cross a boundary were read in full:\n"
    "  * wpdEditComment (utils/class.WpdiscuzHelperAjax.php:910) calls validateNonce() and then "
    "    gates on current_user_can('moderate_comments') OR "
    "    ( isCommentEditable($comment) && canUserEditComment($comment, $currentUser) ), and "
    "    refuses outright when the comment is in trash/spam or carries the META_KEY_CLOSED meta.\n"
    "  * wpdiscuzDeleteDataWithEmail (utils/class.WpdiscuzHelperEmail.php:123) deletes every "
    "    comment for an email address, but only after get_transient(TRS_USER_HASH . $key) resolves "
    "    to a valid address - and that key is generateUserActionHash()'s "
    "    hash_hmac('sha256', $email, get_option(OPTION_SLUG_HASH_KEY)) (:263), i.e. HMAC under a "
    "    per-site secret, so it cannot be computed from the victim's address.\n"
    "This release also carries explicit @security-fix annotations (e.g. CVE-2025-68997 rate "
    "limiting on userRate), so the unauthenticated paths are actively maintained."
)

WPD_ADMIN = (
    "Administrator-only settings surface. The options import/export "
    "(options/class.WpdiscuzOptions.php:1990 and :2008) runs inside "
    "check_admin_referer('wc_tools_form', ...) on the plugin's settings screen, and "
    "WpdiscuzHelper::disableAddonsDemo (utils/class.WpdiscuzHelper.php:615) opens with "
    "current_user_can('manage_options') && wp_verify_nonce(...). PR:H either way."
)

WPD_TAB_INCLUDE = (
    "options/html-options.php:869 does include_once $filePath, but $filePath is "
    "$setting['file_path'] taken from the plugin's own registered settings-tab array - not from "
    "the request. The request only supplies $tab = sanitize_key($_GET['wpd_tab']) (:5), which "
    "strips everything outside a-z0-9_- so no traversal sequence survives, and it is used to LOOK "
    "UP the setting rather than to build a path. Admin settings screen besides."
)

WPD_XSS = (
    "themes/default/comment-form.php:235 renders the comment form from the plugin's own form "
    "field definitions and phrase options (admin-configured), not from request input."
)

# ------------------------------------------- customer-reviews-woocommerce -----
C = "customer-reviews-woocommerce"

CR_PUBLIC_FORM = (
    "The nopriv review/Q&A form handlers (cr_submit_review, cr_local_forms_submit, "
    "cr_local_forms_event_click) are the plugin's public review form - accepting a review from a "
    "visitor is the feature. They still verify their own frontend nonce, and the review-permission "
    "setting (CR_Forms_Settings::get_default_review_permissions) decides whether anonymous "
    "submission is allowed at all."
)

CR_UPLOAD = (
    "Unauthenticated media upload, opened in full because that is a Wordfence High-Threat shape. "
    "It closes as an INTENTIONAL, type-restricted upload: upload_media_files "
    "(includes/blocks/class-cr-all-reviews.php:1353) requires "
    "get_option('ivole_attach_image') === 'yes' (off by default), then "
    "check_ajax_referer('cr-upload-images-frontend','cr_nonce'), then a review-permission check "
    "that forces login unless the admin chose 'anybody', then a size limit, and then an extension "
    "test that takes the LAST dot-segment of the filename and requires it to be in the strict "
    "allow-list ['png','gif','jpg','jpeg','mp4','mpeg','ogg','webm','mov','avi'] "
    "(CR_Reviews::is_valid_file_type, includes/reviews/class-cr-reviews.php:220). So "
    "'shell.php.jpg' resolves to jpg and 'shell.jpg.php' is rejected, and media_handle_upload() "
    "re-checks the type itself. Wordfence lists 'Safe filetype uploads where intentional' as a "
    "common false positive."
)

CR_DELETE_MEDIA = (
    "cr_local_forms_delete_media is nopriv and does call wp_delete_attachment( $id, true ), but it "
    "first requires $image_decoded['key'] === get_post_meta( $attachmentId, 'cr-upload-temp-key', "
    "true ) (includes/reminders/class-cr-local-forms-ajax.php:170). That meta is set only on "
    "attachments this plugin just uploaded, to bin2hex( openssl_random_pseudo_bytes( 10 ) ) - 20 "
    "hex characters returned only to the uploader. A normal media-library attachment has no such "
    "meta, so get_post_meta returns '' and the strict comparison cannot be satisfied (the earlier "
    "truthiness test blocks sending an empty key). No arbitrary attachment deletion."
)

CR_ADMIN = (
    "Administrator-only. The import paths check current_user_can('manage_options') plus a nonce "
    "(includes/import-export/class-cr-import-reviews.php:178/190 and :373/384, and the Q&A "
    "importer alongside it), and the settings/admin-menu registrations are admin screens. The "
    "Google product-feed category file is likewise built on the admin settings screen. PR:H."
)

CR_TAGS = (
    "includes/tags/cr-tags-page.php - the redirect target and the echoed value are built from the "
    "plugin's own tag records and admin settings, not from request parameters. Open redirect is "
    "out of scope at Patchstack and Wordfence in any case."
)

FPS = [
    (W, "class.WpdiscuzCore.php", 136, WPD_NOPRIV),
    (W, "class.WpdiscuzCore.php", 138, WPD_NOPRIV),
    (W, "utils/class.WpdiscuzHelperAjax.php", 53, WPD_NOPRIV),
    (W, "utils/class.WpdiscuzHelperAjax.php", 62, WPD_NOPRIV),
    (W, "utils/class.WpdiscuzHelperAjax.php", 67, WPD_NOPRIV),
    (W, "utils/class.WpdiscuzHelperAjax.php", 68, WPD_NOPRIV),
    (W, "utils/class.WpdiscuzHelperEmail.php", 30, WPD_NOPRIV),
    (W, "utils/class.WpdiscuzHelperEmail.php", 32, WPD_NOPRIV),
    (W, "options/class.WpdiscuzOptions.php", 1990, WPD_ADMIN),
    (W, "options/class.WpdiscuzOptions.php", 2008, WPD_ADMIN),
    (W, "options/html-options.php", 869, WPD_TAB_INCLUDE),
    (W, "utils/class.WpdiscuzHelper.php", 615, WPD_ADMIN),
    (W, "themes/default/comment-form.php", 235, WPD_XSS),

    (C, "includes/blocks/class-cr-all-reviews.php", 26, CR_PUBLIC_FORM),
    (C, "includes/blocks/class-cr-all-reviews.php", 29, CR_UPLOAD),
    (C, "includes/blocks/class-cr-all-reviews.php", 1421, CR_UPLOAD),
    (C, "includes/reminders/class-cr-local-forms-ajax.php", 20, CR_PUBLIC_FORM),
    (C, "includes/reminders/class-cr-local-forms-ajax.php", 21, CR_PUBLIC_FORM),
    (C, "includes/reminders/class-cr-local-forms-ajax.php", 22, CR_UPLOAD),
    (C, "includes/reminders/class-cr-local-forms-ajax.php", 23, CR_UPLOAD),
    (C, "includes/reminders/class-cr-local-forms-ajax.php", 25, CR_DELETE_MEDIA),
    (C, "includes/reviews/class-cr-reviews.php", 61, CR_PUBLIC_FORM),
    (C, "includes/reviews/class-cr-reviews.php", 64, CR_PUBLIC_FORM),
    (C, "includes/settings/class-cr-admin-menu-settings.php", 59, CR_ADMIN),
    (C, "includes/settings/class-cr-admin.php", 18, CR_ADMIN),
    (C, "includes/settings/class-cr-admin.php", 19, CR_ADMIN),
    (C, "includes/google/class-cr-product-feed-categories.php", 337, CR_ADMIN),
    (C, "includes/import-export/class-cr-import-qna.php", 374, CR_ADMIN),
    (C, "includes/import-export/class-cr-import-reviews.php", 399, CR_ADMIN),
    (C, "includes/tags/cr-tags-page.php", 232, CR_TAGS),
    (C, "includes/tags/cr-tags-page.php", 353, CR_TAGS),
    (C, "", 0, CR_UPLOAD),
]

ok = 0
for target, path, line, reason in FPS:
    while True:
        r = kb.mark_manual_fp(target, path, line, reason)
        if r == "not_found":
            break
        ok += 1
print(f"marked {ok} manual FP(s)")
