"""Sixth manual-FP batch — email-subscribers 5.9.32 (engine-1 read, all 21 candidates)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rt import kb  # noqa: E402

S = "email-subscribers"

ROUTER = (
    "ES_Router::handle_ajax_request (lite/includes/classes/class-es-router.php:42) IS an "
    "arbitrary-static-method gadget - call_user_func( array( $handler_class, $method ), $data ) "
    "with $handler_class = 'ES_' . ucwords($_REQUEST['handler']) . '_Controller' and $method "
    "checked only by method_exists()/is_callable(). It closes on reachability, checked both ways:\n"
    "  (a) check_ajax_referer('ig-es-admin-ajax-nonce','security') - that nonce is minted only in "
    "      lite/admin/class-email-subscribers-admin.php:218 and :488 and "
    "      lite/includes/classes/class-es-import-subscribers.php:61, all behind an "
    "      ES()->is_es_admin_screen() early-return, so it never reaches a low-privileged user;\n"
    "  (b) ES_Common::ig_es_can_access() (lite/includes/class-es-common.php:1814) requires "
    "      $user->has_cap('manage_options') in the free plugin - the filter below it is a Premium "
    "      hook, so Lite has no lower path.\n"
    "Deliberately traced to the nonce's minting site rather than stopping at 'a nonce exists', "
    "because this exact shape inverted into a real finding in wp-google-map-plugin this round."
)

NOTICE_DISMISS = (
    "Admin-notice dismissal AJAX (ig_es_dismiss_*_notice) and the upsell-flow toggle. Each "
    "verifies check_ajax_referer('ig-es-admin-ajax-nonce','security') and then "
    "ES_Common::ig_es_can_access(), and ig_es_save_upsell_flow additionally constrains the value "
    "with in_array( $flow, array( 'pricing', 'direct' ), true ) before update_option. Even "
    "unguarded this class is out of scope: Wordfence lists 'Dismissing notices via CSRF or "
    "missing authorization' as a common false positive and Patchstack explicitly rejects "
    "access-control issues that only dismiss an admin notice."
)

MJML = (
    "wp_ajax_nopriv_ig_es_convert_to_mjml really is registered (class-es-gutenberg-editor.php:69), "
    "so the unauthenticated shape is there - but the handler first requires "
    "wp_verify_nonce($_POST['_wpnonce'], 'ig_es_convert_to_mjml_nonce'), and that nonce is minted "
    "in exactly one place (lite/admin/class-email-subscribers-admin.php:2266) localized onto the "
    "'gutenberg-editor' script, which is enqueued only on the campaign block-editor admin screen. "
    "The handler itself then runs wp_kses_post() over the content and does pure string assembly "
    "into an <mjml> document - no file, no XML parser, no outbound request - so even if the nonce "
    "leaked the impact would be echoing back sanitised markup. Worth noting as latent hardening "
    "debt (the nopriv registration serves no purpose), not as a vulnerability."
)

LOG_ALLOWLIST = (
    "file_get_contents( IG_LOG_DIR . $log_file_name ) is inside "
    "if ( in_array( $log_file_name, $log_files, true ) ), where $log_files is the enumerated list "
    "of real files in the log directory - a strict allow-list, so no traversal value survives, and "
    "the else branch prints 'Sorry, you are not allowed to view logs.'"
)

FEEDBACK_SSRF = (
    "wp_remote_post( $this->get_api_url( $is_dev_mode ), $args ) - the host comes from the class's "
    "own get_api_url() (the Icegram feedback endpoint, selected by a dev-mode boolean), not from "
    "request data. Only the payload varies, so there is no request-controlled destination."
)

REDIRECT = (
    "Not an open redirect. $response['redirection_url'] is read from the FORM's stored settings "
    "($form_settings['redirection_url'] at class-es-handle-subscription.php:484), which an "
    "administrator configures when building the subscription form - it is never taken from the "
    "request. Worth a hardening note only: line 528 uses wp_safe_redirect() while :781 and :793 "
    "use wp_redirect(), an inconsistency in the same file. Open redirect is out of scope at both "
    "Patchstack and Wordfence in any case."
)

FPS = [
    ("lite/includes/classes/class-es-router.php", 90, ROUTER),
    ("lite/admin/class-email-subscribers-admin.php", 65, NOTICE_DISMISS),
    ("lite/admin/class-email-subscribers-admin.php", 111, NOTICE_DISMISS),
    ("lite/admin/class-email-subscribers-admin.php", 114, NOTICE_DISMISS),
    ("lite/admin/class-email-subscribers-admin.php", 116, NOTICE_DISMISS),
    ("lite/includes/services/class-es-service-email-sending.php", 132, NOTICE_DISMISS),
    ("lite/includes/services/class-es-service-email-sending.php", 134, NOTICE_DISMISS),
    ("lite/includes/classes/class-es-gutenberg-editor.php", 69, MJML),
    ("lite/includes/classes/class-es-handle-subscription.php", 156,
     "wp_ajax_nopriv_es_add_subscriber is the plugin's PUBLIC subscription form handler - adding a "
     "subscriber is its entire purpose, and it still verifies the 'es-subscribe' nonce that the "
     "form prints. A visitor subscribing is the feature, not a boundary crossing."),
    ("lite/includes/classes/class-email-subscribers-logs.php", 93, LOG_ALLOWLIST),
    ("lite/includes/feedback/class-ig-feedback.php", 2048, FEEDBACK_SSRF),
    ("lite/includes/classes/class-es-handle-subscription.php", 781, REDIRECT),
    ("lite/includes/classes/class-es-handle-subscription.php", 793, REDIRECT),
]

ok = miss = 0
for path, line, reason in FPS:
    # duplicates exist in the KB for several of these lines; loop until exhausted
    while True:
        r = kb.mark_manual_fp(S, path, line, reason)
        if r == "not_found":
            break
        ok += 1
print(f"marked {ok} manual FP(s)")
