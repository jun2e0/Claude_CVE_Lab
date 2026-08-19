#!/usr/bin/env python3
"""Close 20260819 VDP-mode round #2 (band 5k-30k, seed 15737, 10 targets).

1 dynamically-confirmed finding:
  F1 datafeedr-api 1.4.2 — missing-authz + CSRF on wp_ajax_search_form: any Subscriber
  (or CSRF against an admin) invokes the credentialed Datafeedr API relay -> discloses
  configured merchant/network data + consumes the site's paid API quota. CWE-862/CWE-352,
  low impact (no key disclosure, no SSRF, no injection). venue = WPScan.

bulk_scan produced 0 backstop candidates across all 10 targets, so no FP reconciliation is
needed (UNREAD stays 0). The other 9 targets were read to conclusion by the fan-out (clean).
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb
from rt.verifier import VerifiedFinding

f1 = VerifiedFinding(
    plugin="datafeedr-api", version="1.4.2",
    file="classes/class-dfrapi-initialize.php", line=16,
    vuln_class="broken_access_control",
    sink="Dfrapi_SearchForm::ajaxHandler() -> dfrapi_api_get_merchants_by_id()/dfrapi_api_get_all_networks() (functions/global.php:2079/1890): credentialed wp_remote_post to api.datafeedr.com using the site's stored access_id/secret_key; echoes returned merchant/network data",
    code="add_action('wp_ajax_search_form', [$this,'ajax_search_form']); function ajax_search_form(){ $sform=new Dfrapi_SearchForm(); echo $sform->ajaxHandler(); die; }  // no check_ajax_referer, no current_user_can",
    engines=["engine1-manual", "dynamic"], agreement=True,
    guards=["none (no nonce, no capability). Sibling handlers dfrapi_delete_cached_api_data / dfrapi_test_api_connection both call check_ajax_referer('dfrapi_ajax_nonce')+current_user_can('edit_posts'); this one has neither."],
    verdict="confirmed", confidence="high",
    severity_hint="low",
    source="$_POST['command'] and $_POST['value'] (class-dfrapi-searchform.php:521-522)",
    rationale=(
        "wp_ajax_search_form (registered unconditionally in Dfrapi_Initialize::__construct, "
        "class-dfrapi-initialize.php:16) routes to ajax_search_form() -> Dfrapi_SearchForm::ajaxHandler() "
        "with NO nonce and NO capability check. Being a wp_ajax_ (not nopriv) action it is reachable by "
        "ANY authenticated user (Subscriber+); the absent nonce also makes it CSRF-reachable against an "
        "admin. The four commands (choose_network/choose_merchant/names_network/names_merchant) all drive "
        "the site's credentialed Datafeedr API relay and echo the returned network/merchant data. Impact "
        "is low: it does NOT disclose the API keys, injects no SQL/HTML, and the outbound destination is "
        "fixed (api.datafeedr.com) so it is not SSRF. Net: a low-priv/CSRF actor can (a) consume the "
        "site's paid Datafeedr API quota, (b) read the configured network/merchant names+ids, (c) write "
        "md5-keyed transient caches. CWE-862 + CWE-352."),
    diff=(
        "--- a/classes/class-dfrapi-initialize.php\n+++ b/classes/class-dfrapi-initialize.php\n@@\n"
        "     function ajax_search_form() {\n"
        "+        if ( ! current_user_can( 'edit_posts' ) ) { wp_die( -1, 403 ); }\n"
        "+        check_ajax_referer( 'dfrapi_ajax_nonce', 'dfrapi_security' );\n"
        "         $sform = new Dfrapi_SearchForm();\n"
        "         echo $sform->ajaxHandler();\n"
        "         die;\n"
        "     }\n"
        "// (match the guards already used by the plugin's sibling AJAX handlers)"),
    verification=[
        {"engine": "dynamic", "method": "http-e2e", "verdict": "confirmed",
         "evidence": "Subscriber rt_sub2 (edit_posts=NO), NO nonce, POST /wp-admin/admin-ajax.php action=search_form&command=names_merchant. (A) value=777 (pre-seeded transient) -> body '<span>RT_LEAKED_MERCHANT_777</span>' with NO outbound call (configured-merchant disclosure). (B) value=999/888 (uncached) -> body from the intercepted API response AND pre_http_request interceptor logged 'OUTBOUND url=http://api.datafeedr.com/merchants creds_access_id=YES' (subscriber drove the credentialed relay; secret used for signature, not sent plaintext). (C) baseline no-cookies -> '0' (needs login = any Subscriber). Outbound to api.datafeedr.com fully intercepted via a temp pre_http_request mu-plugin (transport is 'wordpress'=wp_remote_post, so no third-party infrastructure was contacted)."},
        {"engine": "chain", "method": "escalation", "verdict": "ceiling-identified",
         "evidence": "value -> ary() -> string array used only to (a) build an md5-derived transient NAME (not attacker-arbitrary) and (b) pass ids to the fixed-destination API; no $wpdb (no SQLi), no arbitrary option/transient name, no key echo. Worst realistic case: repeated calls exhaust the site's PAID Datafeedr API quota (A:L, financial/availability of the import feature) + disclose the affiliate merchant/network config (C:L) + CSRF an admin into the same. No path to privesc/RCE/SSRF/key-disclosure. Ceiling identified."},
    ],
    dynamic={"verdict": "confirmed",
             "evidence": "Subscriber (no nonce/cap) both disclosed configured merchant data and drove the credentialed api.datafeedr.com relay; unauth gets 0.",
             "escalation_attempted": "No SQLi (no $wpdb; ids only build md5 transient name), no arbitrary option/transient name, no key disclosure, fixed destination (not SSRF). Ceiling = paid-API-quota exhaustion + affiliate-config disclosure + admin-CSRF. No higher class reachable."},
)
kb.record(f1, {
    "wordpress": "7.0.1", "php": "8.3.32", "docker_image": "wordpress:latest", "os": "linux/amd64",
    "plugin_sha256": "9cdc4aee4cb72fc8a9864bfd10ca4d3116716cd9be3823a8de4c90b308bad2fd",
    "installs": 5000, "cvss": 4.3,
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:L", "cwe": "CWE-862",
    "venue": "WPScan",
    "precondition": "Any authenticated Subscriber (edit_posts not required); also CSRF against a logged-in admin (no nonce). API keys must be configured for the relay/quota impact; the disclosure of cached merchant data works whenever the cache is populated.",
})

if __name__ == "__main__":
    print(f"recorded datafeedr-api finding id={f1.fingerprint()}")
