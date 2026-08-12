#!/usr/bin/env python3
"""Close 20260812 round 2 (band 10k-100k, seed 88213).

Zero dynamically-confirmed findings. All 39 engine candidates across 20 targets were
read to conclusion (engine-1 manual review) this session and are false positives for
the per-(target,class) reason below. Recurring roots this round: (a) loader-registration
gate (handlers only add_action'd inside current_user_can('manage_options')), which the
authz engine cannot see; (b) admin-only nonce provenance (ajax-nonce minted only in a
manage_options-gated enqueue), so per-handler checkNonce() blocks low-priv; (c) vendored
library internals (google-auth / Guzzle / EDD updater / Appsero) not reachable with
attacker input; (d) fixed option-name constants; (e) intended-by-design output.
"""
import sys
sys.path.insert(0, "scripts")
from rt import kb

SLUGS = set(open("scripts/_slugs_band10k100k_20260812_r2.txt").read().split())

REASON = {
 # ── yaysmtp 2.7.6 ─────────────────────────────────────────────────────
 ("yaysmtp","broken_access_control"): "All wp_ajax_yaysmtp_* handlers in Functions.php are add_action'd inside doHooks() which returns early unless current_user_can('manage_options') -> the actions are never registered for a subscriber (loader-registration blind spot). ImportSettingsOtherPlugins registers without that gate but every handler calls Utils::checkNonce() = wp_verify_nonce($_POST['nonce'],'ajax-nonce'); that nonce is minted only via Settings.php enqueue functions themselves gated by current_user_can('manage_options'), so a subscriber cannot obtain a valid session nonce. RestAPI license routes use permission_callback=current_user_can('manage_options') (AddonLicenseAdapter::get_capability returns 'manage_options'). Admin-only. FP.",
 ("yaysmtp","deserialize"): "Functions.php:547/761 maybe_unserialize($result->email_to) operates on the plugin's OWN email-log DB rows (recipient list the plugin serialized); not attacker-supplied serialized bytes, and reached only from manage_options-gated log-viewer handlers. No object injection. FP.",
 ("yaysmtp","lfi"): "vendor_google_microsoft/google/auth/CredentialsLoader.php file_get_contents reads credential paths from env/config internal to the google-auth library; not reachable with request input through this plugin. FP.",
 ("yaysmtp","options_write"): "Functions.php:117/146 update_option('yaysmtp_settings',...) is inside saveSettings()'s multisite branch, gated by the doHooks manage_options registration + checkNonce. Admin settings save. FP.",
 ("yaysmtp","rce"): "vendor_amazon/GuzzleHttp/Psr7/Uri.php withQueryValue/withoutQueryValue flagged 'callable injection' by the axis, but Guzzle's Uri builds query strings and invokes no user-supplied callable; library-internal FP, not reached with attacker input. FP.",
 ("yaysmtp","xss"): "vendor-prefixed EDD_SL_Plugin_Updater.php admin plugin-update UI echo; library internal, admin-update context. (Separately noted: Settings.php localizes SECURE_AUTH_KEY into admin-only page JS -- a secret-hygiene hardening issue, but manage_options-gated so no privilege boundary is crossed.) FP.",

 # ── website-monetization-by-magenet 1.0.29.3 ──────────────────────────
 ("website-monetization-by-magenet","xss"): "MagenetLinkAutoinstall.php:120 footerFilter echoes (get_option('magenet_links_show_by')==1 ? 'w':'d') inside an HTML comment -- the stored value is compared as a boolean and only the literals 'w'/'d' reach output; the value itself is never echoed. FP.",
 ("website-monetization-by-magenet","options_write"): "The update_option path is the admin settings save, guarded by nonce (per cross-verify). magenet_action_callback only echoes 1|2 (a key-exists status) and writes nothing; magenet_dashboard_action_callback lacks nonce/cap but its only sink is echoing base64-decoded content from the fixed vendor host cp.magenet.com (no attacker-controlled URL or injection point). FP.",

 # ── activecampaign-subscription-forms 8.1.21 ──────────────────────────
 ("activecampaign-subscription-forms","xss"): "get_forms_html_callback echoes $formid/$formname from activecampaign_get_forms_ajax(), which returns get_option('settings_activecampaign')['forms'] -- the admin's cached ActiveCampaign forms, not request input. Output goes into the caller's own AJAX response (not stored for other users); a payload would require controlling the site's connected AC account. Self-XSS at most, no cross-user/unauth reach. FP.",
 ("activecampaign-subscription-forms","options_write"): "Settings persisted from the options-general.php?page=activecampaign admin page (manage_options); fixed option name settings_activecampaign. FP.",

 # ── leadpages 1.3.0 ───────────────────────────────────────────────────
 ("leadpages","options_write"): "Options::set/delete are generic update_option/delete_option wrappers, but every caller passes a FIXED option-name constant (Options::$db_version, $access_token, $this->access_token_option, ...); the $name is never request-controlled and $value is an OAuth token from the provider response. REST writes are permission_callback=current_user_can('manage_options'). FP.",

 # ── tc-custom-javascript 1.2.3 ────────────────────────────────────────
 ("tc-custom-javascript","options_write"): "content.php:22 update_option('tccj_content',...) is guarded by capability + nonce (cross-verify tag). The plugin's purpose is to store admin-authored custom JS. FP.",
 ("tc-custom-javascript","xss"): "frontend.php:12 emits tccj_content site-wide by design -- this plugin exists to inject admin-authored JavaScript into the front end; the value is written only behind cap+nonce. Intended functionality, no low-priv write path. FP.",

 # ── pdfjs-viewer-shortcode 3.1.1 ──────────────────────────────────────
 ("pdfjs-viewer-shortcode","ssrf"): "pdf-proxy.php only fetches an external host when get_option('pdfjs_allow_external_domains')==='on' AND the host is in the admin-managed pdfjs_allowed_domains allowlist; both off by default. The same-host branch permits only URLs whose host equals the site's public host (parse_url host must match) -- it cannot target 127.0.0.1/localhost/169.254.169.254 or arbitrary internal hosts. Residual same-host port access is weak (internal services bind to 127.0.0.1, not the public host). Not a submittable SSRF. FP.",
 ("pdfjs-viewer-shortcode","xss"): "pdf-proxy.php:162 echoes $body but the response is served with Content-Type: application/pdf + X-Content-Type-Options: nosniff + Content-Security-Policy: default-src 'none', so the browser cannot render/execute it as HTML/JS. FP.",

 # ── remove-powered-by-wp 1.6.3 ────────────────────────────────────────
 ("remove-powered-by-wp","broken_access_control"): "ajax_notice_handler (dismiss_rpbw_notice) is guarded by logged_in + nonce and only sets a 'notice dismissed' user-meta flag. A-type BAC: login-gated, trivial impact, no sensitive sink. FP.",

 # ── wc-quantity-plus-minus-button 2.0.9 ───────────────────────────────
 ("wc-quantity-plus-minus-button","broken_access_control"): "appsero/src/license.php refresh_license_api (Appsero SDK) has no cap check but only calls check_license_status(), an idempotent license recheck that writes the FIXED option 'appsero_'.md5(slug).'_manage_license' (not an arbitrary name) with server-returned license data; no attacker input, no sensitive sink. nopriv woocommerce_ajax_add_to_cart is standard guest add-to-cart (product_id absint, WC()->cart->add_to_cart), unauth by design. FP.",
 ("wc-quantity-plus-minus-button","php_object_injection"): "admin/html/main-page.php:20 POI axis on a maybe_unserialize store (key=_recomm) on the admin settings page; plugin-written scalar data, no attacker-supplied serialized object. FP.",

 # ── logo-slider-wp 5.5.5 ──────────────────────────────────────────────
 ("logo-slider-wp","xss"): "display_lgx_logo_slider() uses $atts['id'] only as the post-ID argument to get_post_meta(); it is never echoed (the two error strings are static and omit it), and a non-numeric id falls through to the 'not valid' branch. Rendered content is the admin-configured _lgx_lsp_shortcodes_meta; the shortcode requires edit_posts. No reflected/low-priv XSS. FP.",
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
            skipped.append(key)
            continue
        r = kb.mark_manual_fp(e.get("target"), e.get("file"), int(e.get("line", -1)), reason)
        if r in ("moved", "ok", "recorded", True) or (isinstance(r, str) and r not in ("not_found","refused_confirmed")):
            closed += 1
        else:
            missing.append((e.get("id"), e.get("file"), e.get("line"), r))
    print("closed:", closed)
    if skipped:
        from collections import Counter
        print("NO-REASON (left open):", Counter(skipped))
    if missing:
        print("mark issues:", missing[:10])

if __name__ == "__main__":
    main()
