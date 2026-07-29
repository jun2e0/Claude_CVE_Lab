#!/usr/bin/env python
"""Record the WooCommerce Cart Abandonment Recovery unauthenticated IDOR (delete/overwrite by email)."""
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
    plugin="woo-cart-abandonment-recovery",
    version="2.1.3",
    file="modules/cart-abandonment/classes/class-cartflows-ca-tracking.php",
    line=770,
    vuln_class="broken_access_control",
    sink="nopriv-ajax:cartflows_save_cart_abandonment_data -> wpdb->delete / wpdb->update",
    code=(
        "save_cart_abandonment_data(): check_ajax_referer('cartflows_save_cart_abandonment_data','security') "
        "-> get_checkout_details_by_email($_POST['wcf_email']) -> adopts that row's session_id -> "
        "$wpdb->update(...) when the caller's cart total > 0, else $wpdb->delete(... session_id ...)"
    ),
    engines=["engine1-manual", "engine4-authz", "engine3-dynamic"],
    agreement=True,
    guards=["nonce"],
    verdict="likely_true_positive",
    confidence="high",
    severity_hint="medium",
    source="$_POST['wcf_email']",
    rationale=(
        "The abandoned-cart record is selected by an ATTACKER-SUPPLIED EMAIL ADDRESS with no proof of "
        "ownership. When the caller has no wcf_session_id in their WooCommerce session, "
        "save_cart_abandonment_data() calls get_checkout_details_by_email($_POST['wcf_email']), adopts the "
        "matched row's session_id into the caller's own session, and then either UPDATES that row with the "
        "caller's data (cart total > 0) or DELETES it (cart total 0 - the else branch at the end of the "
        "cart_total check). The endpoint is registered for logged-out callers "
        "(wp_ajax_nopriv_cartflows_save_cart_abandonment_data, tracking class line 41) whenever "
        "wcf_ca_status is 'on', which is the shipped default (class-cartflows-ca-default-meta.php:199). "
        "The only guard is check_ajax_referer('cartflows_save_cart_abandonment_data','security'), and that "
        "token is minted for ANONYMOUS visitors at class-cartflows-ca-tracking.php:413 "
        "(wp_create_nonce inside cart_abandonment_tracking_script, hooked to woocommerce_after_checkout_form "
        "and woocommerce_blocks_enqueue_checkout_block_scripts_after). For a logged-out user WordPress "
        "computes a nonce from uid 0 with an empty session token, so the value is not bound to any session "
        "or browser - it is a site-wide token with a 12-24h lifetime, which is a CSRF token and not "
        "authorization (protocol G-2)."
    ),
    diff=(
        "--- a/modules/cart-abandonment/classes/class-cartflows-ca-tracking.php\n"
        "+++ b/modules/cart-abandonment/classes/class-cartflows-ca-tracking.php\n"
        "@@\n"
        "     public function save_cart_abandonment_data(): void {\n"
        "         check_ajax_referer( 'cartflows_save_cart_abandonment_data', 'security' );\n"
        "@@\n"
        "-            } else {\n"
        "-                $session_checkout_details = $this->get_checkout_details_by_email( $user_email );\n"
        "-                if ( $session_checkout_details ) {\n"
        "-                    $session_id = $session_checkout_details->session_id;\n"
        "-                    WC()->session->set( 'wcf_session_id', $session_id );\n"
        "+            } else {\n"
        "+                // Never adopt an existing row from a bare e-mail address: the caller has not\n"
        "+                // proved ownership of that address. Start a new session row instead, and let the\n"
        "+                // signed recovery link (wcf_ac_token) be the only way to re-attach to an old one.\n"
        "+                $session_id               = md5( uniqid( wp_rand(), true ) );\n"
        "+                $session_checkout_details = null;\n"
        "             }\n"
    ),
    verification=[{
        "method": "engine1_manual_review",
        "result": "hit",
        "detail": "row selected by attacker-supplied email; nopriv endpoint; only guard is an anonymous nonce",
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
        "Lab: WP 7.0.1 / PHP 8.3.32 / MySQL 8.0.46, WooCommerce 10.9.4, "
        "woo-cart-abandonment-recovery 2.1.3, wcf_ca_status='on' (shipped default). "
        "Seeded a victim row in wp_cartflows_ca_cart_abandonment: email=victim@example.test, "
        "session_id=VICTIMSESSION1234, cart_total=99.50, order_status='normal', other_fields carrying the "
        "victim's name/address/phone. "
        "MATRIX (all four requests to /wp-admin/admin-ajax.php): "
        "(1) baseline, bogus action, no cookies -> HTTP 400 '0'. "
        "(2) action=cartflows_save_cart_abandonment_data with a BOGUS nonce, no cookies -> HTTP 403 '-1'. "
        "(3) same action with NO nonce, no cookies -> HTTP 403 '-1'. "
        "(4) same action with a VALID anonymous nonce and NO COOKIES AT ALL, "
        "body only action+security+wcf_email=victim@example.test -> HTTP 200 {\"success\":true}, and the "
        "victim row was GONE from the table (SELECT returned 0 rows). "
        "Re-seeded and repeated with a WooCommerce session that held one product (cart total 19.99): the "
        "victim row SURVIVED but was OVERWRITTEN - cart_total 99.50 -> 19.99, other_fields replaced with the "
        "attacker's values (wcf_billing_address_1='Attacker Street', wcf_phone_number='555-9999'), while "
        "session_id stayed VICTIMSESSION1234, i.e. the victim's record is now bound to the attacker's session. "
        "The nonce used in (4) was produced by wp_create_nonce('cartflows_save_cart_abandonment_data') "
        "evaluated as user 0 - the same value the plugin prints for anonymous visitors at tracking:413 - and "
        "it was accepted from a process that shared NO cookie and NO session with the minting process, which "
        "is the measurement that proves the token is not session-bound. "
        "MEASUREMENT LIMIT, stated plainly: I did not manage to render the checkout page that prints that "
        "token in this lab - WooCommerce 10.9.4 served the block-based checkout (and kept serving block "
        "assets after I switched the page to [woocommerce_checkout]), so neither "
        "woocommerce_after_checkout_form nor woocommerce_blocks_enqueue_checkout_block_scripts_after emitted "
        "the wcf_ca_vars script tag. The public availability of the token is therefore a CODE fact "
        "(tracking:403-427) plus the measured fact that the token is not session-bound - not something I "
        "reproduced end-to-end through the storefront."
    ),
    "escalation_attempted": (
        "S I-1/I-2 pass. (1) Read the whole handler and its helpers: besides delete/overwrite, the INSERT "
        "path stores email + checkout_id ($_POST['wcf_post_id']) + names/phone/address chosen by the caller, "
        "so an unauthenticated attacker can also CREATE rows for arbitrary e-mail addresses, which the "
        "plugin's cron later turns into 'you left something in your cart' mails from the store to those "
        "addresses. Recorded as an additional abuse path, not folded into the score. "
        "(2) Traced the primitive to READ points looking for a disclosure: the recovery link "
        "(class-cartflows-ca-email-schedule.php:138-147) carries wcf_ac_token, and wcf_decode_token() "
        "verifies an HMAC over the payload with wp_salt('auth') and hash_equals - so adopting a victim's "
        "session_id does NOT let the attacker mint a restore link, and no endpoint echoes the row back. The "
        "response is a bare {\"success\":true} for both existing and non-existing e-mails, so there is not "
        "even an enumeration oracle. NO confidentiality impact found - C:N is measured, not assumed. "
        "(3) Looked for a bigger neighbour: the plugin's other nopriv endpoint "
        "(cartflows_skip_cart_tracking_gdpr) only sets a cookie, and wp_ajax_cart_abandonment_install_plugin "
        "maps to WordPress core's own wp_ajax_install_plugin(), which re-checks check_ajax_referer('updates') "
        "and current_user_can('install_plugins') - verified in the lab's wp-admin/includes/ajax-actions.php. "
        "(4) Score stays at the floor: AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N = 5.3."
    ),
}
print("dynamic:", kb.apply_dynamic(entry_id, dyn))

import json  # noqa: E402
p = kb.FINDINGS_DIR / f"{entry_id}.json"
rec = json.loads(p.read_text(encoding="utf-8"))
rec["cvss"] = (
    "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N = 5.3 (claimed: measured unauthenticated deletion AND "
    "attacker-controlled overwrite of another customer's abandoned-cart record, selected by e-mail alone) "
    "| up to I:H = 7.5 when the attacker holds a customer e-mail list, because the same one-shot request "
    "wipes every matching record - not claimed as the base score | C:N and A:N are measured, not assumed: "
    "the endpoint returns no row data and gives no enumeration oracle"
)
p.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
print("cvss written")
