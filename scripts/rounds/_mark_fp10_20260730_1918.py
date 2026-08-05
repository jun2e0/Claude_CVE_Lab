"""Round 2 (2026-07-30 19:18) — manual FP batch 1: tutor 4.0.3 and media-library-assistant 3.39.

Both were read by ENUMERATING every AJAX registration and keeping only handlers that reach a
state-changing sink without an ownership/capability guard, rather than reading the scanner's
candidate lines one by one. Tutor has 137 AJAX registrations; that sweep left 3, and all 3 closed.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

T = "tutor"

TUTOR_SWEEP = (
    "Tutor LMS 4.0.3 was read by enumerating all 137 wp_ajax_ registrations and filtering to "
    "handlers that (a) reach a state-changing sink and (b) contain no ownership or capability "
    "guard. That left three - tutor_create_new_draft_course, tutor_unlink_page_builder and "
    "tutor_quiz_timeout - and each closes on a guard the regex sweep did not know about:\n"
    "  * both Course.php handlers call $this->check_access($course_id) (classes/Course.php:842), "
    "    which is tutor_utils()->can_user_edit_course( get_current_user_id(), $course_id ) when an "
    "    id is supplied and User::is_admin() || User::is_instructor() when it is not;\n"
    "  * tutor_quiz_timeout resolves its attempt through tutor_utils()->is_started_quiz(), whose "
    "    query is $wpdb->prepare( ... WHERE user_id = %d ... ) bound to get_current_user_id() "
    "    (classes/Utils.php:5087), so the row updated is always the caller's own attempt.\n"
    "The plugin's guard vocabulary is User::can() (classes/User.php:166, default capability "
    "'manage_options'), tutor_utils()->check_current_user_capability(), check_access() and "
    "can_user_edit_course(). Recorded here because a sweep that does not know those four names "
    "produces a long list of false leads - my first pass did exactly that.\n"
    "IMPORTANT context for the next round: tutor()->nonce IS printed on the FRONTEND - "
    "classes/Assets.php:197 localizes wp_create_nonce( tutor()->nonce_action ) and its "
    "common_scripts() is hooked to BOTH admin_enqueue_scripts and wp_enqueue_scripts. So for this "
    "plugin 'a nonce is checked' proves nothing about authorization; only the capability and "
    "ownership helpers above do. Every state-changing handler was measured against that."
)

TUTOR_SPECIFIC = {
    ("classes/Withdraw.php", 44): (
        "tutor_save_withdraw_account / tutor_make_an_withdraw: nonce, then "
        "! tutor_utils()->is_instructor( $user_id ) -> error, then a MySQL GET_LOCK named per user "
        "to serialise concurrent requests, then a balance test "
        "( total_pending + amount > available_for_withdraw -> throw ) and a minimum-amount test "
        "that also rejects negative amounts. The withdrawal path is hardened, including against "
        "the race that the lock implies was once reachable."),
    ("classes/User.php", 109): (
        "tutor_switch_profile writes only the tutor_profile_view_mode user meta, and only after "
        "User::can_switch_mode() = is_admin() || is_instructor() (classes/User.php:879). That meta "
        "is read in exactly one place - templates/dashboard/components/header.php:221, to pick a "
        "button label - so it is a display preference, not a capability. Checked because 'switch "
        "profile' is the shape privilege escalation takes."),
    ("classes/Student.php", 43): (
        "tutor_profile_password_reset (Student::tutor_reset_password) operates on "
        "wp_get_current_user() and requires wp_check_password( $previous_password, "
        "$user->user_pass, $user->ID ) before wp_set_password. Self-service password change with "
        "current-password verification - no user id is taken from the request."),
    ("classes/Addons.php", 33): (
        "addon_enable_disable is gated by User::can() (classes/User.php:166), whose default "
        "capability is manage_options. Checked carefully because enabling plugin addons is the "
        "Wordfence 'Plugin / Theme Installation or Activation' class."),
    ("ecommerce/BillingController.php", 71): (
        "save_billing_info verifies the nonce and then OVERWRITES any request-supplied id with "
        "$data['user_id'] = get_current_user_id() (ecommerce/BillingController.php:176), so it "
        "cannot write another customer's billing record. get_billing_info() takes $user_id = 0 and "
        "resolves it through tutor_utils()->get_user_id() (classes/Utils.php:2301), which returns "
        "get_current_user_id() for 0 - and WordPress invokes AJAX callbacks with no arguments, so "
        "the parameter is always 0. It also returns its value rather than echoing JSON, so hooking "
        "it as an AJAX action produces no output at all."),
    ("classes/Options_V2.php", 442): (
        "tutor_import_settings: nonce, then ! User::is_admin() -> error, before "
        "file_get_contents( $_FILES['data']['tmp_name'] ) and the unlink of that same PHP upload "
        "temp file. Administrator only, and the path is PHP's own tmp_name rather than a "
        "request-named path."),
}

MLA = "media-library-assistant"

MLA_NOPRIV = (
    "media-library-assistant registers two genuinely UNAUTHENTICATED handlers - "
    "wp_ajax_nopriv_mla_stream_file and wp_ajax_nopriv_mla_named_transfer "
    "(includes/class-mla-ajax.php:47-51) - in a plugin whose entire job is serving media files. "
    "That is the Arbitrary File Read/Download shape, so it was traced to the end:\n"
    "  * the request carries one opaque argument, decrypted by MLACore::mla_decrypt_item() "
    "    (includes/class-mla-core.php:1127) with AES-256-CBC under "
    "    _get_named_transfer_encryption_key() (:1072) - a 32-character value generated with "
    "    random_bytes(16) and stored per site, so the token cannot be forged;\n"
    "  * the decrypted triple must then satisfy BOTH $item_name === $item->post_name AND "
    "    $item_date === $item->post_date for the post id it names, so a token cannot be pointed at "
    "    a different attachment;\n"
    "  * what is finally streamed is get_attached_file( $item->ID ) - that attachment's own file, "
    "    which is already served from wp-content/uploads.\n"
    "The one request parameter that looked like a command-execution lead, "
    "$_REQUEST['mla_ghostscript_path'] (includes/class-mla-image-processor.php:500), is used only "
    "as a PRESENCE FLAG: the very next line overwrites it with "
    "@file_get_contents( dirname(__FILE__) . '/mla-ghostscript-path.txt' ), a plugin-local file, "
    "and every downstream exec() wraps the value in escapeshellarg(). Confusing code, not a "
    "vulnerability."
)

ok = 0
# tutor: the specific reasons where we have them, the sweep reason for the rest
for e in kb.load_findings():
    if e.get("target") != T:
        continue
    key = (e.get("file"), e.get("line"))
    reason = TUTOR_SPECIFIC.get(key, TUTOR_SWEEP)
    r = kb.mark_manual_fp(T, e.get("file"), e.get("line"), reason)
    if r != "not_found":
        ok += 1

for path, line in (("includes/class-mla-ajax.php", 47), ("includes/class-mla-ajax.php", 51),
                   ("includes/class-mla-image-processor.php", 500),
                   ("includes/class-mla-image-processor.php", 474)):
    while True:
        r = kb.mark_manual_fp(MLA, path, line, MLA_NOPRIV)
        if r == "not_found":
            break
        ok += 1

print(f"marked {ok} manual FP(s)")
