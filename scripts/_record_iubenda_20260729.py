#!/usr/bin/env python
"""Record the iubenda force_reload_radar_config missing-authorization finding.

Reachability is confirmed; the impact is bounded because a SECOND, unrelated guard in the
data layer catches the terminal write. Recorded at its real size, explicitly not submittable.
"""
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
    plugin="iubenda-cookie-law-solution",
    version="3.13.3",
    file="includes/class-radar-service.php",
    line=92,
    vuln_class="broken_access_control",
    sink="wp_ajax_force_reload_radar_config -> send_radar_sync_request() -> wp_remote_get(radar.iubenda.com)",
    code=(
        "add_action('wp_ajax_force_reload_radar_config', array($this, 'force_reload_radar_config')); "
        "public function force_reload_radar_config( bool $is_scheduled_scan = false ) { "
        "$this->send_radar_sync_request($is_scheduled_scan); }   // no nonce, no capability "
        "// contrast, same class: ask_radar_to_send_request() starts with "
        "iub_verify_ajax_request('iub_radar_percentage_reload_nonce', 'iub_nonce')"
    ),
    engines=["engine1-manual", "engine3-dynamic"],
    agreement=True,
    guards=[],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="low",
    source="authenticated request to admin-ajax.php (any role, including Subscriber)",
    rationale=(
        "This plugin registers 17 wp_ajax_ handlers and routes 16 of them through its own guard wrapper "
        "iub_verify_ajax_request($action, $arg, $capability='manage_options'), which checks a nonce AND "
        "current_user_can. force_reload_radar_config is the one that was forgotten: Radar_Service's "
        "constructor registers it unconditionally and the callback goes straight to "
        "send_radar_sync_request(), which performs an authenticated wp_remote_get() to "
        "https://radar.iubenda.com/api/match-async and then writes the response into the site option "
        "iubenda_radar_api_configuration. Any logged-in user down to Subscriber reaches it, and since no "
        "nonce is checked it is CSRF-reachable against an administrator too. What bounds the damage is a "
        "SECOND, unrelated guard: the option write goes through iubenda()->iub_update_options(), which "
        "whitelists the option name and then calls iub_verify_user_capability() (manage_options) before "
        "update_option - so the persistent change is refused. The outbound request, however, has already "
        "happened by then, which is exactly what the dynamic A/B shows."
    ),
    diff=(
        "--- a/includes/class-radar-service.php\n"
        "+++ b/includes/class-radar-service.php\n"
        "@@\n"
        " \tpublic function force_reload_radar_config( bool $is_scheduled_scan = false ) {\n"
        "+\t\t// Same guard the other 16 ajax handlers in this plugin already use.\n"
        "+\t\tif ( defined( 'DOING_AJAX' ) && DOING_AJAX ) {\n"
        "+\t\t\tiub_verify_ajax_request( 'iub_force_reload_radar_config_nonce', 'iub_nonce' );\n"
        "+\t\t}\n"
        " \t\t$this->send_radar_sync_request( $is_scheduled_scan );\n"
        " \t}\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": (
            "1 of 17 ajax handlers bypasses the plugin's own iub_verify_ajax_request wrapper; the "
            "sibling in the same class uses it"
        ),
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
        "Lab: WP 7.0.1 / PHP 8.3.32, iubenda-cookie-law-solution 3.13.3, Subscriber account rt_iub_sub "
        "(user_can manage_options = NO). THIRD-PARTY SAFETY FIRST: the plugin uses only wp_remote_* (no "
        "curl_init/fsockopen anywhere - grepped), so radar.iubenda.com was pinned to 127.0.0.1 in the "
        "container's /etc/hosts (verified with getent) AND every non-loopback request was intercepted by a "
        "pre_http_request filter that logged it and returned a canned {status:in_progress} envelope. "
        "Nothing reached iubenda. "
        "THE MEASUREMENT THAT MATTERS IS NOT THE STATUS CODE. All three subscriber requests answer 403 "
        "with the identical body 'Sorry, you are not authorized to perform this action.', so a "
        "response-code-only check would call this not exploitable. The side effect separates them: "
        "  logged out + force_reload_radar_config   -> HTTP 400, outbound calls made by the site: 0 "
        "  Subscriber + radar_percentage_reload     -> HTTP 403, outbound calls made by the site: 0 "
        "     (guarded sibling: iub_verify_ajax_request dies BEFORE any work) "
        "  Subscriber + force_reload_radar_config   -> HTTP 403, outbound calls made by the site: 1 "
        "     GET https://radar.iubenda.com/api/match-async with header Authorization: Basic <plugin's "
        "     hardcoded devops credential> and body {url: <site url>, detectLegalDocuments: true, "
        "     source: iub_wp_plugin_install_triggered} "
        "So the handler IS entered by a Subscriber and the site does perform the outbound request; the 403 "
        "arrives later, from iub_update_options() -> iub_verify_user_capability(), when it tries to persist "
        "the response into iubenda_radar_api_configuration. "
        "CONTROLS proving the 403 is action-specific and not the plugin breaking admin-ajax for low-privilege "
        "users: same Subscriber cookie, action=rt_bogus_zz -> HTTP 400 (WordPress's own refusal), "
        "action=heartbeat (core) -> HTTP 200. "
        "MEASUREMENT TRAP HIT ON THE WAY: the first A/B ran delete_option() and get_option() in the SAME "
        "wp-cli process, so WP's notoptions cache answered false and BOTH actions looked like 0 outbound "
        "calls - a stale-cache zero (rule 0-b). Flushing notoptions/alloptions before each read is what "
        "revealed the 1-vs-0 difference."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass; it did NOT raise the score, and here is what was tried. (1) Read the whole class: "
        "the only other entry is ask_radar_to_send_request, which is properly guarded. (2) Followed the "
        "primitive to a read point: the vendor response is never echoed back to the caller - check_response() "
        "only wp_send_json()s on a NON-200 reply, and the 200 path goes straight to the option write, which "
        "is refused. So there is no data the attacker gets back. (3) Looked for a second stage: the write "
        "target iubenda_radar_api_configuration is on iub_update_options()'s allow-list, but that function "
        "calls iub_verify_user_capability() before update_option, so a Subscriber cannot poison it; and "
        "since the destination URL comes from a private hardcoded $this->url array and the request body "
        "carries only get_site_url(), there is NO attacker-controlled component - this is not SSRF. The "
        "Basic credential in the header is hardcoded in the plugin source (devops:...), i.e. already public "
        "and NOT the site's own key, so the 'confused deputy over a stored credential' framing that fit "
        "printful does NOT fit here and is deliberately not claimed. (4) Case split: unauthenticated is "
        "refused at 400 (the action is wp_ajax_, not nopriv), so this is Subscriber+ only; CSRF works "
        "against any logged-in user because no nonce is checked. (5) Floor named: what remains is 'a "
        "logged-in low-privilege user, or any logged-in user via CSRF, can make the site issue unlimited "
        "outbound HTTPS requests'. That is a resource-consumption shape, which both Patchstack and Wordfence "
        "exclude as DoS, so this is reported to the vendor and recorded here but NOT packaged for "
        "submission - inflating it into 'credential abuse' or 'SSRF' would be false. "
        "SIDE OBSERVATION, functional not security: the same capability check inside iub_update_options() "
        "also fires during WP-Cron (no current user), so the plugin's own scheduled radar refresh via "
        "iubenda_schedule_reload_radar_config cannot persist its result either."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L = 4.3 (claimed at its real size: a Subscriber, or any logged-in "
    "user via CSRF since no nonce is checked, makes the site perform unlimited outbound HTTPS requests). "
    "C:N and I:N are measured, not assumed - the vendor response is never returned to the caller and the "
    "option write is refused by iub_update_options() -> iub_verify_user_capability(). NOT SUBMITTABLE: the "
    "only impact is resource consumption, which Patchstack and Wordfence both exclude as DoS."
)
rec["submittable"] = False
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss written")
