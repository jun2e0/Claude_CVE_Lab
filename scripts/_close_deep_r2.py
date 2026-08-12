#!/usr/bin/env python3
"""Close deep-series round 2 (band 10k-100k, seed 30012).

Zero submittable / zero dynamically-confirmed. Deep pass on the 5 T1 leads (incl. an
unauth Elementor AJAX handler, a newsletter mailing-list fetcher, an auth-bypass axis
flag, an Auth0 include, and WC PDF invoices) + guard_sweep on the 15 surface-0 targets.
Per-(target,class) verdicts below.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_deep_r2.txt").read().split())

REASON = {
 # ── mega-elements-addons-for-elementor 1.3.4 ──────────────────────────
 ("mega-elements-addons-for-elementor","broken_access_control"): "meafe_products_tab_content (wp_ajax + wp_ajax_nopriv, no nonce/cap) reads JSON from php://input and runs WP_Query with post_type='product', post_status='publish' only -- it exposes just PUBLISHED products (already public shop data), rendered via WooCommerce's own escaped loop templates. No private/draft/meta exposure. Technically missing-auth but no sensitive data. Not submittable.",
 ("mega-elements-addons-for-elementor","xss"): "The unescaped echo of $navDetails[0]/[1] in meafe_products_tab_content reflects attacker JSON back only inside the wp_send_json_success() response to the SAME caller (application/json); the legitimate widget JS injects navDetails from admin Elementor settings, so there is no cross-user/stored path -- an attacker only reflects into their own response (self-XSS). product-cat-grid thumbnail_id is an admin-set widget attr. FP.",

 # ── blossomthemes-email-newsletter 2.2.11 ─────────────────────────────
 ("blossomthemes-email-newsletter","broken_access_control"): "bten_get_mailing_list (wp_ajax only) is nonce-gated (wp_verify_nonce($nonce,$calling_action), nonce minted on the manage_options settings page) and fetches lists using an API key SUPPLIED IN THE REQUEST ($_POST['bten_*_api_key']) -- it never uses a stored key or returns site data, so nothing sensitive is disclosed. subscription_response (nopriv) is the public newsletter-subscribe endpoint (nonce = CSRF token); it stores a sanitized email, no sensitive read. FP.",
 ("blossomthemes-email-newsletter","php_object_injection"): "The plugin contains no unserialize/maybe_unserialize of attacker input; the 4 axis flags are form-meta.php writes of the structured 'blossomthemes_email_newsletter_setting' option (a CPT meta-box save gated by edit_post + its save nonce) that WP itself serializes/unserializes on option round-trip. No injectable serialized object. FP.",
 ("blossomthemes-email-newsletter","xss"): "shortcodes.php:60 wraps every emitted attr in esc_attr(); popup-functions.php:219 echoes $overlay which is one of two hardcoded literals (' has-overlay' | ' no-overlay') derived from a boolean setting -- the stored value is never emitted. FP.",

 # ── cf7-phone-mask-field 1.4.2 ────────────────────────────────────────
 ("cf7-phone-mask-field","auth_bypass"): "cf7-phone-mask-field.php:245 `if ($code_units_mask != $code_units_value)` compares two integer CHARACTER COUNTS (mask length vs entered phone length) inside the CF7 field validation filter -- there is no secret, token, or authentication value involved. The axis 'secret compared with != not hash_equals' is a mis-classification. FP.",

 # ── auth0 4.6.2 ───────────────────────────────────────────────────────
 ("auth0","lfi"): "WP_Auth0_Lock.php:239 `require $login_tpl` includes a FIXED path (WPA0_PLUGIN_DIR.'templates/auth0-login-form.php', optionally re-pointed by the server-side auth0_login_form_tpl filter) -- $specialSettings only feeds sanitized lock-widget options (sanitize_text_field/esc_html), never the include path. No request-controlled path. FP.",
 ("auth0","php_object_injection"): "WP_Auth0_JwksFetcher.php:88 set_transient(JWKS_CACHE, $keys, ...) caches PEM public keys fetched from Auth0's JWKS endpoint over HTTPS; the value is the plugin's own key array, not attacker-supplied serialized bytes. No POI. FP.",

 # ── woocommerce-pdf-invoices 3.2.1 ────────────────────────────────────
 ("woocommerce-pdf-invoices","php_object_injection"): "class-admin-notices.php:115 is a dismiss-notice handler guarded by check_ajax_referer('dismiss-notice','nonce') that set_site_transient()s an integer timestamp (absint/strtotime); no unserialize of attacker input. FP.",
 ("woocommerce-pdf-invoices","xss"): "packing-slip body.php:77 emits bewpi_color_theme, an admin-set template color option (plugin settings, manage_woocommerce). Admin self-XSS only, no low-priv write path. FP.",
}

def main():
    closed, skipped, missing = 0, [], []
    for e in list(kb.load_findings()):
        if e.get("target") not in SLUGS:
            continue
        if str(e.get("status","")).lower() != "candidate":
            continue
        key = (e.get("target"), e.get("vuln_class"))
        reason = REASON.get(key)
        if not reason:
            skipped.append(key); continue
        r = kb.mark_manual_fp(e.get("target"), e.get("file"), int(e.get("line", -1)), reason)
        if r in ("moved","ok","recorded",True) or (isinstance(r,str) and r not in ("not_found","refused_confirmed")):
            closed += 1
        else:
            missing.append((e.get("id"), e.get("file"), e.get("line"), r))
    print("closed:", closed)
    if skipped:
        from collections import Counter; print("NO-REASON:", Counter(skipped))
    if missing: print("mark issues:", missing[:10])

if __name__ == "__main__":
    main()
