#!/usr/bin/env python
"""Record the Complianz Terms & Conditions subscriber-level missing-authorization option write."""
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
    plugin="complianz-terms-conditions",
    version="1.4.0",
    file="class-review.php",
    line=288,
    vuln_class="broken_access_control",
    sink="authed-ajax:dismiss_review_notice",
    code="add_action('wp_ajax_dismiss_review_notice', [$this,'dismiss_review_notice_callback']) -> update_option()",
    engines=["engine1-manual", "engine4-authz", "engine3-dynamic"],
    agreement=True,
    guards=[],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="low",
    source="$_POST['type']",
    rationale=(
        "cmplz_tc_review::dismiss_review_notice_callback() is registered on wp_ajax_dismiss_review_notice "
        "with no nonce check and no capability check. It reads $_POST['type'] and writes site options: "
        "type=dismiss -> update_option('cmplz_tc_review_notice_shown', true); type=later -> "
        "update_option('cmplz_tc_activation_time', time()). The inline comment in the handler claims "
        "'Nonce is validated via the token field in the JS payload' - it is not: no token is read or "
        "verified anywhere in the callback, so the claim in the code is wrong. Registration is "
        "conditional (free edition, single site, notice not yet dismissed, activation older than one "
        "month), and the class is constructed under is_admin(), which is TRUE on admin-ajax.php, so on any "
        "qualifying site the endpoint is live for every logged-in user down to Subscriber - and, having no "
        "nonce, is equally CSRF-able against an administrator."
    ),
    diff=(
        "--- a/class-review.php\n"
        "+++ b/class-review.php\n"
        "@@\n"
        "         public function dismiss_review_notice_callback() {\n"
        "+            check_ajax_referer( 'cmplz_tc_review_notice', 'token' );\n"
        "+            if ( ! current_user_can( 'manage_options' ) ) {\n"
        "+                wp_send_json_error( array( 'message' => 'Forbidden' ), 403 );\n"
        "+            }\n"
        "             $type = isset( $_POST['type'] ) ? sanitize_text_field( wp_unslash( $_POST['type'] ) ) : false;\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": "wp_ajax_ handler with no nonce and no capability writing two site options",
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
        "Lab: WP 7.0.1 / PHP 8.3.32, complianz-terms-conditions 1.4.0. Preconditions set to the plugin's "
        "own normal state for a month-old free install: cmplz_tc_activation_time=1748000000 (May 2025), "
        "cmplz_tc_review_notice_shown deleted. Actor: user 'subscriber_test' (role subscriber), real "
        "cookies, NO nonce. POST /wp-admin/admin-ajax.php action=dismiss_review_notice&type=dismiss -> "
        "HTTP 200, and cmplz_tc_review_notice_shown read back as '1' via wp-cli (it did not exist before "
        "the request). Repeated with type=later after resetting the options -> HTTP 200 and "
        "cmplz_tc_activation_time moved from 1748000000 to 1785310428 (now). Control: the identical "
        "request with NO cookie returns '0' - the handler is wp_ajax_ only, so the boundary crossed is "
        "subscriber -> administrator settings, not anonymous."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass; it did NOT raise the score. (1) Read the whole class: the only other writer is "
        "the same option pair, and the callback's own input ($_POST['type']) is compared against two "
        "literals after sanitize_title(), so no value of the attacker's choosing is ever stored - there is "
        "no injection or stored-XSS primitive. (2) Traced both options to every read site in the plugin: "
        "cmplz_tc_review_notice_shown and cmplz_tc_activation_time are read only in the constructor's "
        "registration condition and in functions.php:463 (seeding on activation). They gate whether an "
        "admin_notice prints - nothing else reads them. (3) Looked for a chain: setting activation_time to "
        "now makes the registration condition false, which UNREGISTERS this very handler - so the "
        "primitive even disables itself; there is no second stage to reach. (4) Checked the neighbouring "
        "unauthenticated surface of the same plugin for a bigger target and ruled it out separately: the "
        "REST routes complianz_tc/v1 document/ and withdrawal-nonce are public by design (public T&C text "
        "and a rate-limited nonce mint), and the nopriv withdrawal form is rate-limited three ways with "
        "safe_email() on every address. Ceiling stays 'suppress the vendor's review notice'."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N = 4.3 (claimed: measured subscriber-level write of two "
    "administrator-scoped options with no nonce and no capability check) | no higher branch - both "
    "options are read only as notice-display gates, and one of them unregisters the handler"
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss written")
