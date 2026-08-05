import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, "scripts")
from rt.verifier import VerifiedFinding
from rt import kb
ctx = {"wordpress":"7.0.1","php":"8.3","docker_image":"wordpress:latest",
       "plugin_sha256":"077f19571390197f2f140dd57137c1c0ba2be024f04309c2756d6cfa6ac4a39c","os":"linux/docker"}
rationale = (
    "SSRF (CWE-918): the REST route POST /gutenberghub-template-library/v1/connections (EditorsKit template library) "
    "is guarded only by current_user_can('edit_posts') + a standard wp_rest nonce, both available to a Contributor. "
    "create_connection() passes the request's attacker-controlled 'connection_uri' (no scheme/host allowlist) into "
    "Gutenberghub_Template_Library_Connections::process_connection(), which does wp_remote_get(add_query_arg(..., "
    "$connection_uri)) (models/gutenberghub-template-library-connections.php:123) and RETURNS the response body "
    "(json_decoded, merged into the connection) to the caller -> read-SSRF disclosing internal-only data. "
    "Dynamically confirmed 2026-08-04: a Contributor (uid17) POSTed connection_uri=http://internal-secret/secret.json "
    "and received the internal-only host's secret JSON in the 200 response; an invalid nonce returned 403 (control)."
)
dyn = {"verdict":"confirmed","engine":"dynamic-manual",
    "evidence":("POST ?rest_route=/gutenberghub-template-library/v1/connections as Contributor rtcontrib with valid "
        "X-WP-Nonce, {connection_uri:'http://internal-secret/secret.json',access_key,product_id} -> HTTP200 body "
        "included {\"rt_internal_secret\":\"SSRF-REACHED-INTERNAL-ONLY-a1b2c3\",...}. Bad nonce -> 403 "
        "rest_cookie_invalid_nonce. internal-secret is reachable only from the WP server (not published)."),
    "chain":("read-SSRF returns the fetched body to a Contributor -> internal service enumeration + disclosure of "
        "internal-only JSON (cloud metadata/IMDS reachable on a real host would raise C to C:H). The attacker-supplied "
        "connection_uri + access_key are also persisted via update_option (stored). No RCE. Floor: Contributor SSRF "
        "with internal-data read-back."),
    "escalation_attempted": True}
vf = VerifiedFinding(plugin="block-options", version="1.40.6",
    file="includes/addons/template-library/models/gutenberghub-template-library-connections.php", line=123,
    vuln_class="ssrf", sink="wp_remote_get",
    code="wp_remote_get(add_query_arg([...], $connection_uri)) in process_connection(); $connection_uri from REST create_connection (edit_posts+wp_rest nonce); body returned",
    engines=["custom","dataflow","manual","dynamic"], agreement=True, guards=["nonce","capability:edit_posts"],
    verdict="confirmed", confidence="high", rationale=rationale,
    severity_hint="medium (CVSS 5.0 AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N floor)",
    diff="--- a/.../gutenberghub-template-library-connections.php\n+++ b/...\n@@ process_connection @@\n+ // validate $connection_uri host against an allowlist (wp_http_validate_url) before wp_remote_get; require manage_options\n",
    source="$request->get_param('connection_uri')")
fid = vf.fingerprint()
print("id=", fid, "record=", kb.record(vf, ctx), "dynamic=", kb.apply_dynamic(fid, dict(dyn), payload="rest_route=/gutenberghub-template-library/v1/connections connection_uri=http://internal-secret/secret.json"))
