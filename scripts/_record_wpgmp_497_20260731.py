"""Record: WP Maps (wp-google-map-plugin) 4.9.7 STILL carries the Subscriber-level
missing-authorization option write on wp_ajax_check_products_updates.

Context that makes this worth a record of its own rather than a note on the 4.9.6 one:
4.9.7 is a SECURITY release for this plugin. The vendor hardened two siblings registered in
the very same function - wpgmp_ajax_call (the LFI dispatcher we reported, now nonce +
manage_options + operation allow-list) and fc_load_template (now check_ajax_referer +
current_user_can('edit_posts'), with "// OK Capability check" comments) - and left
check_products_updates untouched. So the affected range for this defect is NOT "<= 4.9.6";
it reaches the current release.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402

EVIDENCE = (
    "Re-confirmed dynamically against the CURRENT release on local Docker "
    "(WP 7.0.1 / PHP 8.3.32 / wp-google-map-plugin 4.9.7, plugin the only active one).\n"
    "core/class.initiate-core.php:26 registers wp_ajax_check_products_updates inside "
    "_register_flippercode_globals(); the registration is unconditional (no capability gate at "
    "the registration site - checked, because that is exactly what made webp-express a false "
    "positive last round). The handler at :180 contains ZERO guards: grep for "
    "current_user_can|check_ajax_referer|wp_verify_nonce across its body (lines 180-217) "
    "returns 0 matches. $_POST['productslug'] flows unsanitised into "
    "update_option($plugin.'_latest_version', serialize($response)) at :205.\n"
    "MEASURED (poc.py, vendor hosts pinned to 127.0.0.1 + pre_http_request canned response, so "
    "flippercode.com was never contacted):\n"
    "  [1] bogus action, no session            -> HTTP 400 '0'   (standard refusal baseline)\n"
    "  [2] real action, logged OUT             -> HTTP 400 '0'   (so NOT nopriv - authenticated)\n"
    "  [3] Subscriber rtsub_wpgmp, no nonce    -> HTTP 200 {\"status\":\"1\",...}\n"
    "Judged by PERSISTED STATE, not by the 200: wp_options afterwards holds "
    "rtpwned_latest_version and siteurl_latest_version, both absent beforehand (deleted first so "
    "a stale row from the 4.9.6 round could not fake the result), value "
    "a:1:{s:11:\"new_version\";s:5:\"9.9.9\";}, autoload='auto'.\n"
    "Version of the code actually executing was read out of the container, not assumed: "
    "wp-google-map-plugin.php reports 'Version: 4.9.7' and the installed copy's handler body is "
    "the unguarded one."
)

ESCALATION = (
    "Escalation / chaining pass (protocol section I) - result NEGATIVE, recorded because "
    "'did not escalate' is a valid conclusion and the bound belongs in the report:\n"
    "- Primitive traced to its READ sites (section I-2, impact lives at the read not the write): "
    "grep for '_latest_version' across the whole 4.9.7 tree returns exactly ONE hit - the "
    "update_option() write itself. The plugin never reads the option back, so there is no "
    "stored->read second-order chain inside this plugin.\n"
    "- Option NAME is attacker-controlled only as a PREFIX; the code appends a fixed "
    "'_latest_version'. Core switches (users_can_register, default_role, siteurl) are therefore "
    "unreachable. Demonstrated rather than asserted: step 5 posted productslug=siteurl, which "
    "created 'siteurl_latest_version' and left 'siteurl' itself at http://localhost:8080.\n"
    "- Option VALUE is not attacker-controlled - it is whatever the vendor endpoint returns "
    "(the attacker-supplied slug is forwarded to the vendor as a POST field, but the response is "
    "the vendor's). No PHP object injection is claimed: maybe_unserialize() runs on the VENDOR "
    "response body, not on request input.\n"
    "- Outbound request is not forgeable into SSRF: the URL is the hardcoded literal "
    "https://www.flippercode.com/logs/wunpupdates/ - no request input reaches it.\n"
    "- Same-function re-read (section I-1 step 1) reproduces the second defect: $response['body'] "
    "is dereferenced BEFORE is_wp_error($response), so with the vendor unreachable a Subscriber "
    "forces an uncaught Error; the is_wp_error() branch below is dead code. This is availability "
    "only and is explicitly NOT used to inflate the score (DoS is out of scope at Wordfence).\n"
    "- Autoload growth: each call creates a new autoload='auto' row and nothing caps the number, "
    "so a Subscriber can grow the autoloaded option set without bound. Measured, but treated as "
    "the same DoS-flavoured impact above, not as a separate finding.\n"
    "Impact did NOT escalate past 'authenticated (Subscriber) unauthorised option creation with "
    "a non-attacker-controlled value, plus a forced outbound request and a forced fatal'."
)

CVE_DD = (
    "CVE due diligence carried over and re-checked for the 4.9.7 range. Verdict: probably_new "
    "for THIS handler (depth: search - no old-source read, so not claiming 'new' outright).\n"
    "NVD/advisory record for this slug: CVE-2026-9594 (stored XSS <= 4.9.4, location_messages), "
    "CVE-2026-2580 and CVE-2026-3222 (SQLi <= 4.9.1, orderby / location_id) - all fixed by 4.9.6 "
    "and different code. CVE-2026-8732 is WP Maps PRO <= 6.1.0 (wpgmp_temp_access_ajax); that is "
    "the sibling root cause behind the LFI report, not this one. No advisory names an "
    "unauthorised option write via wp_ajax_check_products_updates.\n"
    "IMPORTANT NEW FACT vs the 4.9.6 record: 4.9.7 (2026-07-31) is the vendor's security release "
    "for the dispatcher - changelog 'Security: Added capability validation to the wpgmp_ajax_call "
    "AJAX endpoint'. Verified in the shipped 4.9.7 code: wpgmp_ajax_call now has "
    "check_ajax_referer('fc-call-nonce') + current_user_can('manage_options') + an operation "
    "allow-list, and fc_load_template gained a nonce + edit_posts check. check_products_updates "
    "got nothing. So the vendor's own hardening pass walked past this handler => this is an "
    "INCOMPLETE FIX, and the affected range is <= 4.9.7 (current), not <= 4.9.6."
)

DYN = {
    "verdict": "confirmed",
    "engine": "engine3-dynamic",
    "evidence": EVIDENCE,
    "impact": (
        "Authenticated (Subscriber - the lowest role) missing authorization: any logged-in user "
        "creates WordPress options of their own naming and forces the site to issue an outbound "
        "request to the vendor; when the vendor host is unreachable the same call forces a PHP "
        "fatal. No privilege escalation - the fixed '_latest_version' suffix is the reason, and "
        "it was measured."
    ),
    "root_cause": (
        "core/class.initiate-core.php:26 registers wp_ajax_check_products_updates "
        "unconditionally; the handler at :180 performs no nonce verification and no capability "
        "check before writing update_option($_POST['productslug'].'_latest_version', ...) at :205."
    ),
    "escalation_attempted": ESCALATION,
    "cve_due_diligence": CVE_DD,
    "cvss": (
        "Claimed floor 4.3 CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N - unauthorised creation "
        "of options whose value the attacker does not control, which is the part that is always "
        "true. 5.4 (A:L) is defensible once the forced-fatal branch is counted, and that is the "
        "number the 4.9.6 package used; naming the floor separately because the availability half "
        "is out of scope at one of the target venues."
    ),
    "preconditions": (
        "Plugin active and the attacker holds any account on the site (Subscriber suffices; "
        "open registration makes it self-service). No nonce needed, no admin screen visit needed."
    ),
    "method": "engine3-dynamic + escalation/chain pass + CVE due diligence",
}

print("c29ad63eddcc564d ->", kb.apply_dynamic("c29ad63eddcc564d", DYN))
