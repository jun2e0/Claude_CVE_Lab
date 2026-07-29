#!/usr/bin/env python
"""Record the Printful for WooCommerce unauthenticated credentialed-API proxy."""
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
    plugin="printful-shipping-for-woocommerce",
    version="2.2.12",
    file="includes/class-printful-customizer.php",
    line=128,
    vuln_class="broken_access_control",
    sink="nopriv-ajax:printful_customized_thumb -> Printful_Client->get() (store API credential)",
    code=(
        "add_action('wp_ajax_nopriv_printful_customized_thumb', ...) -> printful_customized_thumb(): "
        "$hashes = array_map('sanitize_text_field', $_GET['hashes']); "
        "$client = Printful_Integration::instance()->get_client();   // loads the stored API key "
        "$response = $client->get('woocommerce/get-hash-images', ['hashes' => implode(',', $hashes)]); "
        "... echo json_encode($response);"
    ),
    engines=["engine1-manual", "engine4-authz", "engine3-dynamic"],
    agreement=True,
    guards=[],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="medium",
    source="$_GET['hashes']",
    rationale=(
        "printful_customized_thumb() is registered for logged-out callers and performs NO nonce check and "
        "NO capability check. It takes an attacker-controlled array of hashes, then calls "
        "Printful_Integration::get_client(), which reads the store's Printful API key out of the "
        "woocommerce_printful_settings option, issues an authenticated request to "
        "https://api.printful.com/woocommerce/get-hash-images with those hashes, and finally echoes the "
        "API's answer back to the caller. Any anonymous visitor therefore gets to spend the store's paid "
        "API credential on requests of their choosing and read the result - a confused deputy over a "
        "credential, which is the shape guard_sweep flags as 'reaches: get_client() -> credential option'. "
        "Every call also makes the site perform a blocking outbound HTTP request, so it doubles as a cheap "
        "amplifier against both the store's API quota and its own PHP workers."
    ),
    diff=(
        "--- a/includes/class-printful-customizer.php\n"
        "+++ b/includes/class-printful-customizer.php\n"
        "@@\n"
        "     public static function printful_customized_thumb() {\n"
        "+        // This endpoint spends the store's Printful credential; it must not be open to the world.\n"
        "+        check_ajax_referer( 'printful_customizer', 'nonce' );\n"
        "+        if ( ! WC()->session || ! WC()->cart ) {\n"
        "+            wp_send_json_error( array( 'message' => 'No cart session' ), 400 );\n"
        "+        }\n"
        "+        // and only look up hashes that actually belong to the caller's own cart:\n"
        "+        $own = wp_list_pluck( WC()->cart->get_cart(), 'pfc_hash' );\n"
        "         if ( empty( $_GET['hashes'] ) || !is_array($_GET['hashes']) ) {\n"
        "             return;\n"
        "         }\n"
        "         $hashes = array_map('sanitize_text_field', $_GET['hashes']);\n"
        "+        $hashes = array_values( array_intersect( $hashes, array_filter( $own ) ) );\n"
        "+        if ( ! $hashes ) {\n"
        "+            wp_send_json_error( array( 'message' => 'No matching cart items' ), 400 );\n"
        "+        }\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": "nopriv AJAX with no nonce/capability that spends the stored API credential and echoes the reply",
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
        "Lab: WP 7.0.1 / PHP 8.3.32, WooCommerce 10.9.4, printful-shipping-for-woocommerce 2.2.12. "
        "THIRD-PARTY SAFETY FIRST: api.printful.com was pinned to 127.0.0.1 in the container's /etc/hosts "
        "(verified with getent) AND a mu-plugin pre_http_request filter intercepted every non-loopback "
        "request, logged it and returned a canned reply - the plugin uses wp_remote_get(), so the filter "
        "is sufficient; nothing ever reached Printful. The API key configured for the test was the fake "
        "string 'RTFAKEKEY000000000000000000000000000000' (the client rejects keys shorter than 32 chars, "
        "which is why an earlier fake key produced only a constructor exception). "
        "MATRIX: bogus action, no cookies -> HTTP 400. Correct action with NO hashes parameter -> HTTP 200 "
        "'0' and NO outbound call (the handler returns early). "
        "ATTACK with no login cookie - only the plain guest WooCommerce session any visitor gets from the "
        "shop - GET /wp-admin/admin-ajax.php?action=printful_customized_thumb&hashes[]=RTHASH1&hashes[]=RTHASH2 "
        "-> HTTP 200 and the body was the API result echoed verbatim: "
        "{\"RTHASH1\":\"https://example.test/rt-canned-image-1.png\",\"RTHASH2\":\"...-2.png\"}. "
        "The interceptor log shows what the site sent on the attacker's behalf: "
        "GET https://api.printful.com/woocommerce/get-hash-images?hashes=RTHASH1%2CRTHASH2 with header "
        "Authorization: Basic <base64 of the store's key> - i.e. both hashes passed through and the "
        "store's credential was attached. "
        "Also measured: with NO WooCommerce session at all the same request still fires the credentialed "
        "outbound call (logged) but then dies at WC()->cart->get_cart() with HTTP 500, so an attacker uses "
        "a throwaway guest session to also read the reply."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass. (1) Same file read to the end: the handler also writes customizer_image into the "
        "caller's OWN cart session, which is self-impact only. (2) Followed the primitive to what it can "
        "read: the endpoint is fixed (woocommerce/get-hash-images), so this is NOT a general SSRF - the "
        "only attacker-controlled part is the hashes list. Reading another customer's design image "
        "therefore requires knowing their pfc_hash, which is stored as order-item meta and hidden from the "
        "UI by hide_hash_from_meta_data(); I did not find a path that discloses those hashes, so "
        "confidentiality is scored N and the 'enumerate other customers' images' reading is explicitly NOT "
        "claimed. (3) Checked the plugin's other surface for something bigger: the REST controller routes "
        "(/access, /size-chart, /store_data, /version) are permission-callback gated. (4) A stub honesty "
        "note per S I-2: my first canned reply was a bare JSON map and the client threw 'Invalid API "
        "response', which would have hidden the echo entirely - the stub had to be shaped like the real "
        "{code, result} envelope before the true behaviour showed. A lazier stub would have produced a "
        "false negative here."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L = 5.3 (claimed: measured unauthenticated use of the store's "
    "Printful API credential with attacker-chosen parameters, response returned to the caller; scored on "
    "the resource/quota abuse that is actually demonstrated) | C:L would apply only if an attacker knows "
    "other customers' pfc_hash values, which I could not obtain - deliberately not claimed"
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss written")
