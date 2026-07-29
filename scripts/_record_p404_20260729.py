#!/usr/bin/env python
"""Record the All 404 Redirect to Homepage subscriber-level missing-authorization option writes."""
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
    plugin="all-404-redirect-to-homepage",
    version="5.6",
    file="functions.php",
    line=335,
    vuln_class="broken_access_control",
    sink="authed-ajax:P404REDIRECT_HideMsg / P404REDIRECT_HideAlert",
    code=(
        "add_action('wp_ajax_P404REDIRECT_HideMsg','P404REDIRECT_HideMsg') -> "
        "add_option('P404REDIRECT_upgrade_msg','hidemsg'); "
        "add_action('wp_ajax_P404REDIRECT_HideAlert','P404REDIRECT_HideAlert') -> "
        "update_option('P404_alert_msg','hidemsg')"
    ),
    engines=["engine1-manual", "engine4-authz", "engine3-dynamic"],
    agreement=True,
    guards=[],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="low",
    source="(no request input needed - action name only)",
    rationale=(
        "Two wp_ajax_ handlers in functions.php write site options with NO nonce check and NO capability "
        "check: P404REDIRECT_HideMsg() (line 335) calls add_option('P404REDIRECT_upgrade_msg','hidemsg') and "
        "P404REDIRECT_HideAlert() (line 340) calls update_option('P404_alert_msg','hidemsg'). Any "
        "authenticated user down to Subscriber can invoke them, and because no nonce is verified they are "
        "also CSRF-able against an administrator. The same file shows the author knows the pattern: "
        "clear_redirects_log_handler() right below verifies wp_verify_nonce('clear_redirects_log') before "
        "acting - so the two above are an omission, not a design choice. The suppressed notice at line 376 "
        "is not a promo but a diagnostic ('You have many broken links...'), shown when the plugin has "
        "recorded more than 500 broken links."
    ),
    diff=(
        "--- a/functions.php\n"
        "+++ b/functions.php\n"
        "@@\n"
        " function P404REDIRECT_HideMsg()\n"
        " {\n"
        "+    check_ajax_referer( 'p404redirect_notice', 'nonce' );\n"
        "+    if ( ! current_user_can( 'manage_options' ) ) {\n"
        "+        wp_send_json_error( array( 'message' => 'Forbidden' ), 403 );\n"
        "+    }\n"
        "     add_option('P404REDIRECT_upgrade_msg', 'hidemsg');\n"
        " }\n"
        "@@ (same guard for P404REDIRECT_HideAlert)\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": "two authed-ajax handlers, no nonce, no capability, each writing a site option",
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
        "Lab: WP 7.0.1 / PHP 8.3.32, all-404-redirect-to-homepage 5.6. Actor: user 'subscriber_test' "
        "(role subscriber), real cookies, NO nonce. Both options were deleted immediately before the test "
        "(wp option delete reported 'Could not delete ... Does it exist?' for both, i.e. they were absent). "
        "POST /wp-admin/admin-ajax.php action=P404REDIRECT_HideAlert -> HTTP 200; "
        "action=P404REDIRECT_HideMsg -> HTTP 200. Reading back with wp-cli: P404_alert_msg='hidemsg' and "
        "P404REDIRECT_upgrade_msg='hidemsg' - both created by the subscriber's requests. Control: the same "
        "request with NO cookie returns '0' (wp_ajax_ only), so the boundary crossed is subscriber -> "
        "administrator settings, not anonymous."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass; no rise. (1) Both handlers read NO request parameter - the stored value is the "
        "literal 'hidemsg', so there is no injection or stored-XSS primitive. (2) Traced both options to "
        "their read sites: functions.php:376 (admin_notices - suppresses the 'you have many broken links' "
        "warning) and functions.php:415 (after_plugin_row - suppresses the upgrade row). Both are pure "
        "display gates; neither feeds a query, a redirect target, a file path or a capability decision. "
        "(3) Looked at the plugin's other entry points for something to chain into: the redirect settings "
        "and the log-clearing handler (clear_redirects_log_handler) DO verify a nonce, and the 404 redirect "
        "target itself is written only through the settings screen. Ceiling: a subscriber (or a CSRF'd "
        "admin) permanently hides an administrator-facing diagnostic notice."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N = 4.3 (claimed: measured subscriber-level write of two "
    "administrator-scoped options with no nonce and no capability check) | no higher branch - both options "
    "are read only as admin-notice display gates"
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss written")
