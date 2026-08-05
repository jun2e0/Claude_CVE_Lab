"""Record reviews-feed 2.9.0 unauthenticated missing-authorization on the relay REST route.

Confirmed dynamically on local Docker with a pre_http_request interceptor, so Smash
Balloon's own infrastructure was never contacted (project scope rule).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

from rt import kb  # noqa: E402
from rt.verifier import VerifiedFinding  # noqa: E402

EVIDENCE = (
    "Unauthenticated (no cookies, no nonce) GET "
    "http://localhost:8080/?rest_route=/SBR/v1/reviews/google&rt_probe=unauth&source=attacker-chosen "
    "-> HTTP 200 and the relay response body is returned to the anonymous caller.\n"
    "Route: BaseProvider::registerRestEndpoint() registers SBR/v1 + '/reviews/<provider>' with "
    "permission_callback => '__return_true' (class/Common/Integrations/Providers/BaseProvider.php:73-77); "
    "the callback getAllReviews() forwards $args->get_params() straight into "
    "SBRelay::call($this->endpoint, ..., 'GET', true) and echoes the result with wp_send_json "
    "(BaseProvider.php:45-52).\n"
    "Interceptor log (pre_http_request, vendor never contacted) shows what the site actually sent:\n"
    "  URL=https://reviews.smashballoon.com/api/v1.0/reviews/google?...&rt_probe=unauth&"
    "source=attacker-chosen&website_url=http%3A%2F%2Flocalhost%3A8080\n"
    "  HEADERS={\"Authorization\":\"Bearer RT-LAB-FAKE-RELAY-TOKEN-abc123\", ...}\n"
    "i.e. the attacker's query parameters are forwarded verbatim and the request is signed with the "
    "site's stored relay credential from the sbr_settings option. Providers registered this way: "
    "google, yelp (one route each)."
)

ESCALATION = (
    "Escalation pass (protocol section I):\n"
    "- The relay host is a plugin constant, so this is NOT SSRF: no attacker control of the "
    "destination host or path (only the query string).\n"
    "- The token itself is never echoed back; only the relay's response body is. So this is "
    "credential USE by an unauthenticated party, not credential disclosure.\n"
    "- Whether attacker-chosen parameters can pull another tenant's review data depends on the "
    "vendor relay's own authorization, which was deliberately NOT tested: querying Smash Balloon's "
    "production API is out of this project's scope. Impact is therefore reported as bounded, and "
    "C:H is NOT claimed.\n"
    "- No write primitive on this route (GET only; removeSource/sources endpoints are registered "
    "separately and are capability-checked).\n"
    "Impact did not escalate past 'unauthenticated use of the site's licensed relay credential with "
    "attacker-controlled parameters + response disclosure + quota abuse'."
)

vf = VerifiedFinding(
    plugin="reviews-feed",
    version="2.9.0",
    file="class/Common/Integrations/Providers/BaseProvider.php",
    line=73,
    vuln_class="broken_access_control",
    sink="register_rest_route:permission_callback=__return_true",
    code="register_rest_route(SBR_REST_DOMAIN, '/' . $this->endpoint, ['permission_callback' => '__return_true'])",
    engines=["manual-engine1", "engine4-authz", "engine3-dynamic"],
    agreement=True,
    guards=[],
    verdict="confirmed",
    confidence="high",
    rationale=(
        "Public REST route with permission_callback => __return_true whose handler spends the site's "
        "stored relay credential on attacker-supplied parameters and returns the vendor response. "
        "Missing authorization (CWE-862); confirmed unauthenticated end to end in the lab with the "
        "outbound call intercepted so no third-party service was touched."
    ),
    severity_hint="medium",
    diff=(
        "--- a/class/Common/Integrations/Providers/BaseProvider.php\n"
        "+++ b/class/Common/Integrations/Providers/BaseProvider.php\n"
        "@@\n"
        "         register_rest_route(SBR_REST_DOMAIN, '/' . $this->endpoint, array(\n"
        "             'methods' => 'GET',\n"
        "             'callback' => [$this, 'getAllReviews'],\n"
        "-            'permission_callback' => '__return_true'\n"
        "+            'permission_callback' => function () {\n"
        "+                return current_user_can('manage_options');\n"
        "+            },\n"
        "         ));\n"
        "# The route exists for the plugin's own admin builder screens, so an\n"
        "# admin capability check (plus the existing admin nonce) is the fix.\n"
        "# If a front-end feed must call it, mint a dedicated public nonce and\n"
        "# restrict the forwarded parameters to an allowlist instead of passing\n"
        "# $args->get_params() through."
    ),
    source="$request->get_params()",
    rule_id="manual-authz-rest-open",
)

dyn = {
    "verdict": "confirmed",
    "engine": "engine3-dynamic",
    "evidence": EVIDENCE,
    "impact": (
        "Unauthenticated missing authorization: any anonymous visitor can drive the site's Smash "
        "Balloon Relay integration with their own parameters using the site's stored Bearer token, "
        "and read the vendor response (credential/quota abuse + response disclosure)."
    ),
    "root_cause": (
        "BaseProvider::registerRestEndpoint() uses permission_callback => '__return_true' for a "
        "route that performs a credentialed outbound call and returns its body."
    ),
    "escalation_attempted": ESCALATION,
    "cvss": (
        "Claimed 5.3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N - unauthenticated use of the "
        "site's relay credential with response disclosure. Higher (C:H) only if the vendor relay "
        "returns other tenants' data for attacker-chosen parameters, which was NOT tested (third-"
        "party infrastructure is out of scope), so it is not claimed."
    ),
    "method": "engine3-dynamic + escalation/chain pass",
}

print("record:", kb.record(vf, {"wordpress": "7.0.1", "php": "8.x", "docker_image": "wordpress:latest"}))
# find the id we just wrote and fold the dynamic result in
for e in kb.load_findings():
    if (e.get("target") == "reviews-feed"
            and e.get("file") == vf.file and int(e.get("line", -1)) == vf.line):
        print("apply_dynamic:", kb.apply_dynamic(e["id"], dyn), e["id"])
        break
else:
    print("WARN: record not found after write")
