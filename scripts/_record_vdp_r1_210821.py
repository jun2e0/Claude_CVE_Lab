#!/usr/bin/env python3
"""Record the R1 (band 1k-10k, VDP, seed 210821) dynamically-confirmed findings."""
from __future__ import annotations
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)

from scripts.rt import kb
from scripts.rt.report import VerifiedFinding

# ---------- wc-payphone-gateway — Unauthenticated arbitrary/mass order cancellation ----------
payphone = VerifiedFinding(
    plugin='wc-payphone-gateway',
    version='3.2.6',
    file='includes/payphone-gateway-btn-payment.php',
    line=248,
    vuln_class='missing_authorization_unauth_order_cancellation',
    sink="$order->update_status('cancelled', esc_html($msg)) on an attacker-chosen order id, reached from the "
         "unauthenticated wc-api callback woocommerce_api_payphone_gateway_btn_payment (payphone_g_btn_check_response "
         "at :214 -> do_action payphone_g_btn_response -> payphone_g_btn_response at :235)",
    code="$order_id = $request['clientTransactionId']; $order = wc_get_order($order_id); "
         "if (isset($request['msg'])) { $order->update_status('cancelled', esc_html($msg)); ... }",
    engines=['engine1-manual', 'engine3-dynamic'],
    agreement=True,
    guards=['NONE — no nonce, no capability, no HMAC/signature validation of the PayPhone callback (only if(!empty($_REQUEST)))'],
    verdict='confirmed',
    confidence='high',
    rationale=(
        "The gateway registers Payphone_Gateway_Btn_Payment unconditionally via the woocommerce_payment_gateways "
        "filter (payphone-gateway-btn-loader.php:22/37), so WooCommerce instantiates it and its constructor hook "
        "add_action('woocommerce_api_payphone_gateway_btn_payment', 'payphone_g_btn_check_response') "
        "(payphone-gateway-btn-payment.php:52) is live on every request. The callback is reachable UNAUTHENTICATED at "
        "/?wc-api=payphone_gateway_btn_payment. payphone_g_btn_check_response() (:214) has NO nonce, NO capability check, "
        "and NO signature/HMAC verification of the PayPhone callback — the only gate is if(!empty($_REQUEST)). It "
        "sanitizes $_REQUEST and fires do_action('payphone_g_btn_response', $req). payphone_g_btn_response() (:235) takes "
        "$order_id = $req['clientTransactionId'] (attacker-controlled, = sequential WooCommerce order/post id), loads "
        "wc_get_order($order_id) with no ownership check, and if $req['msg'] is set calls "
        "$order->update_status('cancelled', esc_html($msg)) at :248 — no PayPhone round-trip needed. "
        "Dynamically confirmed 2026-08-21 in local Docker (WooCommerce active, plugin v3.2.6): an unauthenticated "
        "curl (no cookies) GET /?wc-api=payphone_gateway_btn_payment&clientTransactionId=647&msg=pwned_by_researcher "
        "flipped order 647 processing->cancelled with the note 'pwned_by_researcher Order status changed from Processing "
        "to Cancelled.' Chaining (sequential-id mass primitive, measured per I-2b): 3 fresh orders in processing/on-hold/"
        "completed (ids 648/649/650) were all forced to cancelled by enumerating ids — INCLUDING an already-completed "
        "order — so an attacker loops clientTransactionId=1..N to cancel the entire order book (business disruption + "
        "WooCommerce stock restoration + cancellation emails). CVSS ~8.1 (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:L). "
        "Venue WPScan: order-status manipulation is order-limited BAC (Patchstack mVDP-only; the path reaches no "
        "credential/sensitive object so PS 'bac' condition is unmet) and business-logic (Wordfence out-of-scope + "
        "installs 2,000<50k)."
    ),
    severity_hint='high',
    diff="",
    verification=[
        {"method": "manual", "evidence": "grep: gateway registered via woocommerce_payment_gateways filter (loader:22/37); "
         "wc-api hook in constructor (payment.php:52); check_response has only if(!empty($_REQUEST)); response() uses "
         "$_REQUEST['clientTransactionId'] as order id and update_status('cancelled') at :248 with no auth/ownership."},
        {"method": "dynamic-verification", "evidence": "Unauth curl (no cookies) to /?wc-api=payphone_gateway_btn_payment"
         "&clientTransactionId=647&msg=pwned_by_researcher -> order 647 processing->cancelled, attacker msg landed in "
         "order note. Mass primitive: ids 648(processing)/649(on-hold)/650(completed) all -> cancelled via id enumeration."},
        {"method": "escalation", "evidence": "Chained to mass cancellation (sequential ids, no per-order secret). "
         "NEGATIVE (measured): payment-completion forgery (statusCode==3 'approved' path) NOT forgeable — it calls "
         "Payphone_Gateway_Btn_Response->confirm() against the hardcoded real PSP host pay.payphonetodoesposible.com; "
         "msg is esc_html'd into the note so no stored XSS; no data read / account takeover / RCE. Impact held at High."},
    ],
    dynamic={
        "confirmed": True,
        "role": "unauthenticated",
        "endpoint": "/?wc-api=payphone_gateway_btn_payment",
        "params": "clientTransactionId=<order_id>&msg=<any>",
        "orders_cancelled": [647, 648, 649, 650],
        "escalation_attempted": (
            "Enumerated sequential order ids -> mass cancellation of all orders (measured 4/4 incl a completed order). "
            "Tried to escalate to payment-completion forgery (mark unpaid order paid): NOT achievable — confirm() hits "
            "the hardcoded PSP host, so statusCode==3 cannot be forged. No read/RCE/XSS chain (msg esc_html'd). "
            "CVSS stays ~8.1 (I:H/A:L, C:N)."
        ),
    },
    source='manual+dynamic',
    rule_id='payphone-unauth-wcapi-order-cancellation',
)

# ---------- etracker — config-conditional unauth IDOR order-data disclosure ----------
etracker = VerifiedFinding(
    plugin='etracker',
    version='2.7.7',
    file='src/Frontend/Hooks/ECommerceAPI.php',
    line=170,
    vuln_class='idor_unauth_order_data_disclosure',
    sink="wc_get_order($_GET['order_id']) with no ownership check -> order number/total/currency/product line-items "
         "json_encode'd into an inline wc_enqueue_js sendEvent('order', {...}) script echoed to the anonymous visitor "
         "(ECommerceAPI.php:222-225)",
    code="$order_id = $_GET[$param_name] ?? ''; if (is_numeric($order_id)) { $this->handle_order($order_id); }",
    engines=['engine1-manual', 'engine3-dynamic'],
    agreement=True,
    guards=['is_numeric($order_id) only — NO capability, NO nonce, NO order-ownership/current-user check'],
    verdict='confirmed',
    confidence='high',
    rationale=(
        "The [etracker_send_wc_order] shortcode (registered in define_ecommerce_hooks whenever WooCommerce is active and "
        "the request is non-admin — Etracker_Main.php:261-285; NO etracker account config required) calls "
        "handle_order_shortcode() which reads $_GET['order_id'] (name overridable via the order_id_parameter_name attr), "
        "gates it only with is_numeric(), and passes it to handle_order() -> wc_get_order($order_id) with NO ownership "
        "check. handle_order builds {orderNumber, orderPrice(total), currency, basket:{products:[{name,sku/id,price,"
        "category,quantity}]}} and embeds it via wc_enqueue_js into an inline sendEvent('order', {...}) footer script. "
        "So on any public page that contains the shortcode, an unauthenticated visitor supplying ?order_id=N reads that "
        "order's number, total, and product line-items. Dynamically confirmed 2026-08-21: unauth curl of "
        "/etracker-order-test/?order_id=654 returned "
        "sendEvent('order', {\"orderNumber\":\"654\",\"orderPrice\":\"1998.00\",\"currency\":\"USD\",\"basket\":"
        "{\"products\":[{\"product\":{\"name\":\"Secret Product SKU-XYZ\",...}],\"quantity\":2}}); changing to "
        "?order_id=647 returned order 647 -> arbitrary-order IDOR. CONDITIONAL on the site placing the shortcode on a "
        "public page (its documented use is custom order-confirmation pages). Venue WPScan (order-data IDOR = Patchstack "
        "mVDP-only; PS-reject/WF-reject as order-manipulation). CVSS ~5.3 (AV:N/AC:L/PR:N/UI:N/C:L/I:N/A:N)."
    ),
    severity_hint='medium',
    diff="",
    verification=[
        {"method": "manual", "evidence": "grep: shortcode registered without account-config gate (Etracker_Main.php:261 "
         "only checks is_admin()/woocommerce-enabled); handler is_numeric-only; wc_get_order + json into wc_enqueue_js."},
        {"method": "dynamic-verification", "evidence": "unauth curl /etracker-order-test/?order_id=654 leaked order 654 "
         "(orderNumber 654, orderPrice 1998.00, product 'Secret Product SKU-XYZ' x2) in the page JS; ?order_id=647 leaked "
         "a different order -> arbitrary-order read, no ownership check."},
        {"method": "escalation", "evidence": "Read-only order-data disclosure; no write/state-change and no credential "
         "reachable. Config-conditional (needs shortcode placement). No upward chain."},
    ],
    dynamic={
        "confirmed": True,
        "role": "unauthenticated",
        "endpoint": "/<page-with-[etracker_send_wc_order]>/?order_id=<id>",
        "leaked_order_ids": [654, 647],
        "escalation_attempted": "None available — read-only, config-conditional; no state change, no credential path.",
    },
    source='manual+dynamic',
    rule_id='etracker-shortcode-unauth-order-idor',
)

# ---------- client-portal — unauth REST private-page metadata enumeration ----------
clientportal = VerifiedFinding(
    plugin='client-portal',
    version='1.2.2',
    file='index.php',
    line=179,
    vuln_class='info_disclosure_unauth_rest_metadata_enum',
    sink="auto-created REST route /wp-json/wp/v2/private-page (CPT registered with show_in_rest=>true, public=>true, "
         "publicly_queryable=>true and NO permission_callback) exposes title.rendered + author id + slug of every "
         "private-page to anonymous users",
    code="register_post_type('private-page', array(... 'public'=>true, 'publicly_queryable'=>true, 'show_in_rest'=>true))",
    engines=['engine1-manual', 'engine3-dynamic'],
    agreement=True,
    guards=['the_content filter cp_restrict_content protects CONTENT only (returns restricted message for non-authors); '
            'title/author/slug metadata NOT covered by that filter'],
    verdict='confirmed',
    confidence='high',
    rationale=(
        "cp_create_post_type() registers the 'private-page' CPT with show_in_rest=>true (index.php:179) and no "
        "permission_callback, so /wp-json/wp/v2/private-page is unauthenticated. The plugin's cp_restrict_content() "
        "guard runs on the_content and DOES protect the rendered CONTENT in REST, but the REST response still exposes "
        "each private page's title.rendered (which is the client/user display name in portal usage), author id, slug, "
        "date and enables id enumeration. Dynamically confirmed 2026-08-21: unauth curl of /wp-json/wp/v2/private-page "
        "returned title 'Secret Client Portal Page For Alice' and an author id, while content.rendered correctly showed "
        "the 'You do not have permission to view this page.' message (the CONFIDENTIAL body was NOT leaked). LOW severity "
        "metadata disclosure/enumeration (Patchstack rejects enumeration/info-disclosure; WPScan-marginal). "
        "CVSS ~5.3 (AV:N/AC:L/PR:N/UI:N/C:L/I:N/A:N) at most; practically lower since content stays protected."
    ),
    severity_hint='low',
    diff="",
    verification=[
        {"method": "manual", "evidence": "grep: CPT registered show_in_rest=>true, public=>true, no permission_callback "
         "(index.php:166-192); cp_restrict_content only filters the_content (index.php:253-272)."},
        {"method": "dynamic-verification", "evidence": "unauth curl /wp-json/wp/v2/private-page leaked title 'Secret "
         "Client Portal Page For Alice' + author id; content.rendered = restricted message (confidential body protected)."},
        {"method": "escalation", "evidence": "Metadata/enumeration only; the_content guard blocks the private body. "
         "No write, no content read, no credential path. No upward chain."},
    ],
    dynamic={
        "confirmed": True,
        "role": "unauthenticated",
        "endpoint": "/wp-json/wp/v2/private-page",
        "leaked": "title.rendered + author id + slug (content protected)",
        "escalation_attempted": "None — content stays behind the_content guard; metadata-only, no chain.",
    },
    source='manual+dynamic',
    rule_id='client-portal-cpt-show-in-rest-metadata-leak',
)

for vf in [payphone, etracker, clientportal]:
    r = kb.record(vf)
    print(f"[record] {vf.plugin} {vf.version} @ {vf.file}:{vf.line} -> {r}  fp={vf.fingerprint()}")
