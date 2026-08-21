#!/usr/bin/env python3
"""Record R2 (1k-10k, VDP, seed 210822) confirmed findings + close FP candidates."""
from __future__ import annotations
import sys
sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)

from scripts.rt import kb
from scripts.rt.report import VerifiedFinding

# ---------- skydropx — Unauthenticated missing authorization / arbitrary settings change (wc-api family) ----------
skydropx_wcapi = VerifiedFinding(
    plugin='skydropx',
    version='1.1.3',
    file='includes/class-skydropx-legacy-controllers.php',
    line=89,
    vuln_class='missing_authorization_unauth_settings_change',
    sink="update_option('SKYDROPX_SHOP_ID'/'SKYDROPX_TOKEN') in skydropx_set_configs (:112-113); "
         "update_option('SKYDROPX_ENABLE_QUOTATION'/'SKYDROPX_COUNTRY_QUOTATION') in skydropx_toggle_quotation (:64-65); "
         "service->deactivate_from_v3() (delete_api_keys + delete_option + clean_webhooks + shipping-zone remove + "
         "deactivate_plugins) in deactivate_from_v3 (:161)",
    code="add_action('woocommerce_api_skydropx-configs', ...'skydropx_set_configs'); // no permission check",
    engines=['engine1-manual', 'engine3-dynamic'],
    agreement=True,
    guards=['NONE on any of the woocommerce_api_skydropx-* handlers — no nonce, no capability, no auth header, no signature'],
    verdict='confirmed',
    confidence='high',
    rationale=(
        "The plugin wires four legacy WooCommerce API (wc-api) endpoints unconditionally in "
        "includes/class-skydropx.php:289-295 (woocommerce_api_skydropx-configs / -uninstall / -quotation-toggle / "
        "-quotation-status). WooCommerce fires do_action('woocommerce_api_<slug>') for ANY unauthenticated request to "
        "/?wc-api=<slug>, and NONE of the handlers perform any authorization (no nonce, capability, login, or signature). "
        "Impact: (a) /?wc-api=skydropx-configs (POST JSON {shop_id,token}) -> update_option SKYDROPX_SHOP_ID/SKYDROPX_TOKEN "
        "= unauthenticated overwrite of the store's Skydropx API token/shop id (shipping-integration hijack); "
        "(b) /?wc-api=skydropx-quotation-status -> returns SKYDROPX_SHOP_ID unauthenticated (config disclosure); "
        "(c) /?wc-api=skydropx-quotation-toggle -> toggles quotation + forces shipping-zone creation; "
        "(d) /?wc-api=skydropx-uninstall (POST) -> service->deactivate_from_v3(): delete_api_keys() (deletes the WooCommerce "
        "REST API keys the plugin created), delete_option SKYDROPX_SHOP_ID/ENABLE_QUOTATION, clean webhooks, remove the "
        "Skydropx shipping zone, and deactivate_plugins(SKYDROPX_PLUGIN_BASE) -> destructive teardown + plugin disabled. "
        "Dynamically confirmed 2026-08-21 (WP 7.0.1, WooCommerce active, skydropx 1.1.3, no cookies): "
        "(1) POST /?wc-api=skydropx-configs {shop_id:ATTACKER_SHOP_666,token:ATTACKER_TOKEN_PWNED} -> {success:true}, "
        "options flipped from LEGIT_SHOP_123/LEGIT_SECRET_TOKEN_ABC to the attacker values; "
        "(2) GET /?wc-api=skydropx-quotation-status returned shop_id LEGIT_SHOP_123; "
        "(4) POST /?wc-api=skydropx-uninstall -> {success:true}, plugin active->inactive, SKYDROPX_SHOP_ID deleted. "
        "CWE-862 Missing Authorization. CVSS 3.1 8.6 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:L; the destructive uninstall "
        "arguably A:H -> up to ~9.1). Venue Patchstack+WPScan (settings-change with significant site impact: config "
        "hijack + destructive plugin/shipping teardown, code-verified). Measured limit: the config-read endpoint returns "
        "shop_id but NOT the token, so there is no unauthenticated token DISCLOSURE (only overwrite); no RCE/account "
        "takeover chain. Not a duplicate: no public advisory for skydropx (only unrelated WP-core wp2shell CVEs)."
    ),
    severity_hint='high',
    diff="",
    verification=[
        {"method": "manual", "evidence": "grep: 4 woocommerce_api_skydropx-* add_action wired unconditionally "
         "(class-skydropx.php:289-295); handlers in class-skydropx-legacy-controllers.php have no nonce/cap/auth; "
         "set_configs -> update_option TOKEN/SHOP_ID (:112-113); deactivate_from_v3 -> service delete_api_keys + "
         "delete_option + deactivate_plugins (service.php:67-92)."},
        {"method": "dynamic-verification", "evidence": "unauth curl (no cookies): configs POST overwrote "
         "SKYDROPX_SHOP_ID/TOKEN to attacker values ({success:true}); quotation-status GET disclosed shop_id; uninstall "
         "POST deactivated the plugin (active->inactive) and deleted SKYDROPX_SHOP_ID."},
        {"method": "escalation", "evidence": "Chained the family: config overwrite (I:H, token/shop hijack) + destructive "
         "uninstall (A, shipping/checkout teardown + plugin disabled). NEGATIVE (measured): token is write-only (read "
         "endpoint returns only shop_id) so no unauth token disclosure; no RCE/account-takeover primitive. A second unauth "
         "path exists via the REST permission_callback fail-open (separate record)."},
    ],
    dynamic={
        "confirmed": True,
        "role": "unauthenticated",
        "endpoints": ["/?wc-api=skydropx-configs", "/?wc-api=skydropx-quotation-status",
                      "/?wc-api=skydropx-quotation-toggle", "/?wc-api=skydropx-uninstall"],
        "escalation_attempted": "config overwrite + destructive uninstall confirmed; token not disclosed (write-only); "
                                "no RCE/ATO. Second unauth path = REST fail-open (separate record).",
    },
    source='manual+dynamic',
    rule_id='skydropx-unauth-wcapi-missing-authorization',
)

# ---------- skydropx — REST permission_callback fail-open (second unauth path) ----------
skydropx_rest = VerifiedFinding(
    plugin='skydropx',
    version='1.1.3',
    file='routes/class-skydropx-routes.php',
    line=255,
    vuln_class='auth_bypass_rest_permission_callback_failopen',
    sink="same sinks as the wc-api family (update_option SHOP_ID/TOKEN/quotation, service deactivate) reached via the "
         "REST routes skydropx/v1/{configs,quotation-toggle,quotation-status,uninstall}",
    code="return new \\WP_REST_Response($response, 403); // truthy -> WP treats permission as GRANTED",
    engines=['engine1-manual', 'engine3-dynamic'],
    agreement=True,
    guards=['skydropx_verify_api_keys permission_callback FAILS OPEN: on invalid base64/no-colon and on invalid '
            'credentials it returns a WP_REST_Response (truthy, not false/WP_Error) -> WordPress grants permission'],
    verdict='confirmed',
    confidence='high',
    rationale=(
        "The four REST routes skydropx/v1/{quotation-toggle,quotation-status,configs,uninstall} are all registered with "
        "permission_callback => skydropx_verify_api_keys (routes/class-skydropx-routes.php:62-69). That callback returns "
        "`new WP_REST_Response($response, 403)` on the invalid-base64/no-colon path (:271-278) and on the invalid-"
        "credentials path (:301-310). In the WordPress REST API a permission_callback must return true / false / WP_Error; "
        "any other truthy value (a WP_REST_Response object IS truthy and is NOT a WP_Error) is treated as PERMISSION "
        "GRANTED, so the route callback runs anyway. An unauthenticated attacker sending any malformed or wrong "
        "Authorization: Basic header therefore reaches the same sensitive sinks as the wc-api family. "
        "Dynamically confirmed 2026-08-21: POST /wp-json/skydropx/v1/quotation-toggle with Authorization: Basic "
        "Zm9vOmJhcg== (base64 'foo:bar' = invalid credentials) returned {success:true} and flipped "
        "SKYDROPX_COUNTRY_QUOTATION from BEFORE_XX to PWNED_BY_FAILOPEN despite the credentials being rejected. "
        "CWE-862/CWE-863. Same venue/impact as the wc-api family; this is a distinct root cause (broken guard vs no guard) "
        "so both must be fixed. Fix: return false or a WP_Error from the permission_callback on every failure path."
    ),
    severity_hint='high',
    diff="",
    verification=[
        {"method": "manual", "evidence": "grep: permission_callback skydropx_verify_api_keys returns WP_REST_Response(403) "
         "(truthy) on invalid-base64 (:271) and invalid-credentials (:301) instead of false/WP_Error; only the missing/"
         "prefix-invalid header path returns a falsy value."},
        {"method": "dynamic-verification", "evidence": "POST /wp-json/skydropx/v1/quotation-toggle with wrong Basic creds "
         "(foo:bar) -> {success:true}; SKYDROPX_COUNTRY_QUOTATION BEFORE_XX -> PWNED_BY_FAILOPEN (write executed despite "
         "invalid credentials)."},
        {"method": "escalation", "evidence": "Second unauth path to the same sinks as the wc-api family (config overwrite, "
         "uninstall). No additional primitive beyond that family."},
    ],
    dynamic={
        "confirmed": True,
        "role": "unauthenticated (invalid Basic auth accepted)",
        "endpoint": "/wp-json/skydropx/v1/quotation-toggle (and /configs, /uninstall)",
        "escalation_attempted": "reaches the same sinks as the wc-api family; no further chain.",
    },
    source='manual+dynamic',
    rule_id='skydropx-rest-permission-callback-failopen',
)

# ---------- payment-gateway-via-borgun — low unauth order-note injection (CWE-862, not VDP-qualifying) ----------
borgun_note = VerifiedFinding(
    plugin='payment-gateway-via-borgun-for-woocommerce',
    version='1.3.41',
    file='includes/class-wc-gateway-borgun.php',
    line=949,
    vuln_class='missing_authorization_low_ordernote_injection',
    sink="$order->add_order_note(sanitize_text_field($_REQUEST['errordescription'])) on an attacker-chosen pending "
         "borgun order via the before_woocommerce_pay hook checkout_payment_handler()",
    code="if ($_REQUEST['status']==='ERROR') { $error = sanitize_text_field(wp_unslash($_REQUEST['errordescription'])); $order->add_order_note($error); }",
    engines=['engine1-manual'],
    agreement=True,
    guards=['none on the ERROR branch (the CANCEL branch is current_user_can(cancel_order)-gated); value is sanitize_text_field-escaped'],
    verdict='likely_true_positive',
    confidence='low',
    rationale=(
        "checkout_payment_handler() (class-wc-gateway-borgun.php:915, hooked before_woocommerce_pay, unauth-reachable via "
        "/checkout/order-pay/<id>/?status=ERROR&errordescription=...) adds a sanitize_text_field'd order note to an "
        "attacker-chosen pending borgun order with no auth/ownership guard (CWE-862). LOW impact: sanitized-text note "
        "spoofing / nuisance only, no state change, no sensitive sink; vdp_qualifies=false. IMPORTANT context: the "
        "payment-COMPLETION IPN paths (handle_webhook_callback :656, check_confirmation_borgun_response :743) are correctly "
        "guarded by an order-bound HMAC-SHA256 (check_order_hash, :421) using the merchant secret, so payment-status "
        "forgery is NOT possible (backstop 'no signature' premise was false). Venue: WPScan at best; not Patchstack "
        "(low-impact, sanitized). Recorded for completeness."
    ),
    severity_hint='low',
    diff="",
    verification=[
        {"method": "manual", "evidence": "grep/read: ERROR branch adds sanitized order note unauth; completion paths "
         "HMAC-guarded by check_order_hash (:421-440)."},
        {"method": "escalation", "evidence": "No chain: sanitized text, no state change, no sensitive sink. Completion "
         "forgery blocked by HMAC. Stays low."},
    ],
    dynamic=None,
    source='manual',
    rule_id='borgun-unauth-ordernote-injection-low',
)

for vf in [skydropx_wcapi, skydropx_rest, borgun_note]:
    r = kb.record(vf)
    print(f"[record] {vf.plugin} {vf.version} @ {vf.file}:{vf.line} -> {r}  fp={vf.fingerprint()}")

# ---------- close backstop FP candidates (deep-read verdicts) ----------
FPS = [
    ('bulk-change-media-author','bulk-change-media-author.php',98,
     'Deep-read: $_SERVER[REQUEST_URI] echoed unescaped into a form action attribute, BUT the page is an admin submenu '
     'gated by manage_options (add_submenu_page cap arg); admin-only reflected XSS is out of Patchstack scope (admins '
     'hold unfiltered_html on single-site) and marginal on WPScan.'),
    ('bulk-change-media-author','bulk-change-media-author.php',117,'Deep-read: same admin-only (manage_options) reflected sink family as :98. Out of VDP scope.'),
    ('bulk-change-media-author','bulk-change-media-author.php',132,'Deep-read: same admin-only (manage_options) reflected sink family as :98. Out of VDP scope.'),
    ('bulk-change-media-author','bulk-change-media-author.php',157,'Deep-read: same admin-only (manage_options) reflected sink family as :98. Out of VDP scope.'),
    ('duo-wordpress','duo_wordpress.php',302,'Deep-read: official Duo 2FA plugin. custom-regex-only XSS flag; the settings-page reflected sinks are manage_options/manage_network gated and Duo Web SDK v2 faithful impl. FP (admin-scope, not corroborated by semgrep/dataflow).'),
    ('duo-wordpress','duo_wordpress.php',307,'Deep-read: same as :302 — custom-regex-only, admin-scope settings page. FP.'),
    ('duo-wordpress','duo_wordpress.php',312,'Deep-read: same as :302 — custom-regex-only, admin-scope settings page. FP.'),
    ('duo-wordpress','duo_wordpress.php',448,'Deep-read: update_site_option is the network/super-admin settings SAVE, gated by capability + settings context (fixed option keys). type A, not attacker-controlled option name/value. FP.'),
    ('duo-wordpress','duo_wordpress.php',453,'Deep-read: same super-admin settings-save family as :448 (fixed key). type A FP.'),
    ('duo-wordpress','duo_wordpress.php',458,'Deep-read: same super-admin settings-save family as :448 (fixed key). type A FP.'),
    ('duo-wordpress','duo_wordpress.php',463,'Deep-read: same super-admin settings-save family as :448 (fixed key). type A FP.'),
    ('duo-wordpress','duo_wordpress.php',471,'Deep-read: same super-admin settings-save family as :448 (fixed key). type A FP.'),
    ('payment-gateway-via-borgun-for-woocommerce','includes/class-wc-gateway-borgun.php',172,
     'Deep-read: the suspected unauth webhook order-completion (handle_webhook_callback) is guarded by an order-bound '
     'HMAC-SHA256 (check_order_hash, :421, hash_hmac(sha256, WC-{id}|{total}|{currency}, merchant_secret)); handler '
     'rejects unless orderhash matches. Backstop "no signature guard" premise is FALSE -> not forgeable. FP. (A separate '
     'LOW unauth order-note injection at :949 is recorded on its own.)'),
    ('random-content','class-random-content.php',292,
     'Deep-read: engine7 RCE axis is a FALSE POSITIVE — the array_map at :292 uses a HARDCODED closure over integer DB '
     'post IDs, not an attacker-controlled callable. No call_user_func/$cb() on tainted input anywhere. The unauth REST '
     'route is read-only rendering of privileged CPT content.'),
]
for slug,f,ln,reason in FPS:
    r = kb.mark_manual_fp(slug,f,ln,reason)
    print(f"[fp] {slug} {f}:{ln} -> {r}")
