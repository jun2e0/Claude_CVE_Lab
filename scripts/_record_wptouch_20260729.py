#!/usr/bin/env python
"""Record the WPtouch subscriber-level missing-authorization option writes."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402
from rt.verifier import VerifiedFinding  # noqa: E402

vf = VerifiedFinding(
    plugin="wptouch",
    version="4.3.62",
    file="core/compat.php",
    line=237,
    vuln_class="broken_access_control",
    sink="authed-ajax:disable_plugin_incompatibility_notice (+2 siblings)",
    code=(
        "add_action('wp_ajax_disable_plugin_incompatibility_notice','wptouch_disable_plugin_incompatibility_notice') "
        "-> $dismissed[] = sanitize_text_field($_GET['plugin']); update_option('_wptouch-disable-plugin-incompat-notice', $dismissed); "
        "same shape for wp_ajax_disable_theme_incompatibility_notice (compat.php:166) and "
        "wp_ajax_disable_newsletter_notice (wptouch.php:161)"
    ),
    engines=["engine1-manual", "engine4-authz", "engine3-dynamic"],
    agreement=True,
    guards=[],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="low",
    source="$_GET['plugin']",
    rationale=(
        "Three wp_ajax_ handlers are registered with NO nonce check and NO capability check, and each "
        "writes a site option: wptouch_disable_free_newsletter_signup_notice() -> "
        "update_option('wptouch-disable-free-newsletter-notice', 1); "
        "wptouch_disable_theme_incompatibility_notice() -> appends the active theme to "
        "'_wptouch-disable-theme-incompat-notice'; wptouch_disable_plugin_incompatibility_notice() -> "
        "appends $_GET['plugin'] to '_wptouch-disable-plugin-incompat-notice'. The third one is the "
        "notable one: unlike the equivalents found earlier today in other plugins, it stores an "
        "ATTACKER-SUPPLIED STRING, and it appends without de-duplication or bound, so repeated calls "
        "grow the option indefinitely. Any authenticated user down to Subscriber can invoke all three, "
        "and with no nonce they are also CSRF-able against an administrator."
    ),
    diff=(
        "--- a/core/compat.php\n"
        "+++ b/core/compat.php\n"
        "@@\n"
        " function wptouch_disable_plugin_incompatibility_notice() {\n"
        "+    check_ajax_referer( 'wptouch_dismiss_notice', 'nonce' );\n"
        "+    if ( ! current_user_can( 'manage_options' ) ) {\n"
        "+        wp_send_json_error( array( 'message' => 'Forbidden' ), 403 );\n"
        "+    }\n"
        "     if ( empty( $_GET['plugin'] ) ) {\n"
        "@@\n"
        "     $dismissed_plugin_incompat_notices = get_option( '_wptouch-disable-plugin-incompat-notice', array() );\n"
        "-    $dismissed_plugin_incompat_notices[] = $plugin_name;\n"
        "+    if ( ! in_array( $plugin_name, $dismissed_plugin_incompat_notices, true ) ) {\n"
        "+        $dismissed_plugin_incompat_notices[] = $plugin_name;   // also stops unbounded growth\n"
        "+    }\n"
        "@@ (same guard for wptouch_disable_theme_incompatibility_notice and\n"
        "    wptouch_disable_free_newsletter_signup_notice)\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": "three authed-ajax handlers, no nonce, no capability, each writing a site option",
    }],
)

status = kb.record(vf, context={
    "wordpress": "7.0.1", "php": "8.3.32",
    "docker_image": "wordpress:latest", "os": "Windows 11",
})
entry_id = vf.fingerprint()
print("recorded:", status, entry_id)

dyn = {
    "verdict": "confirmed",
    "method": "engine3-dynamic+escalation",
    "evidence": (
        "Lab: WP 7.0.1 / PHP 8.3.32, wptouch 4.3.62. Actor: 'subscriber_test' (role subscriber), real "
        "cookies, NO nonce. All three options were deleted first (wp-cli reported the third as absent). "
        "POST action=disable_newsletter_notice -> HTTP 200, option wptouch-disable-free-newsletter-notice "
        "= \"1\". POST action=disable_theme_incompatibility_notice -> HTTP 200, "
        "_wptouch-disable-theme-incompat-notice = [\"phlox\"] (the active theme). "
        "GET/POST action=disable_plugin_incompatibility_notice&plugin=RT_INJECTED_BY_SUBSCRIBER -> HTTP 200, "
        "_wptouch-disable-plugin-incompat-notice = [\"RT_INJECTED_BY_SUBSCRIBER\"] - i.e. a subscriber's "
        "own string is now stored in an administrator-scoped option. Control: the same request with NO "
        "cookie returns '0' (wp_ajax_ only), so the boundary crossed is subscriber -> administrator "
        "settings, not anonymous."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass; it did NOT raise the score. (1) The one handler that stores attacker input was "
        "the obvious stored-XSS candidate, so its option was traced to every read site: "
        "compat.php:196 wptouch_incompatible_plugin_notice_has_been_dismissed() feeds it to "
        "wptouch_is_value_in_options_array(), a membership test - the stored string is NEVER echoed "
        "(the notice at compat.php:185 prints $incompatible_plugin, which comes from the plugin's own "
        "hardcoded incompatibility list, not from the option). So no stored XSS: REJECTED and not "
        "claimed. (2) Unbounded append is real (no in_array de-dup), so repeated calls inflate "
        "wp_options; recorded as a note, not scored, because resource-exhaustion is out of scope at the "
        "venues we use. (3) Looked at the plugin's bigger neighbours for a chain: "
        "wp_ajax_nopriv_upload_file LOOKS unauthenticated but handle_upload_file() requires "
        "wp_verify_nonce('wptouch_admin') AND current_user_can('manage_options'); "
        "wp_ajax_nopriv_wptouch_client_ajax is gated by a frontend-minted nonce and then only fires "
        "do_action('wptouch_ajax_' . $action) - and no wptouch_ajax_* listener exists in the plugin, so "
        "there is no sink to reach. Ceiling stays: a subscriber (or a CSRF'd admin) suppresses WPtouch's "
        "admin notices and writes a chosen string into one of its options."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N = 4.3 (claimed: measured subscriber-level write of three "
    "administrator-scoped options with no nonce and no capability check, one of them storing an "
    "attacker-chosen string) | no higher branch - the stored string is only ever compared, never "
    "echoed, so the stored-XSS reading was tested and rejected"
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss written")
