# woocommerce-fortnox-integration v4.7.2 — LEAD CANDIDATE (HIGH, source-confirmed)
## FINDING 1: auth-bypass via HTTP_REFERER "checkout context" -> arbitrary fortnox_* option write
CLASS: Broken Access Control / privilege escalation (B-type, low-priv->sensitive sink)
File: inc/fortnox/class-wf-ajax.php
Entry: add_action('wp_ajax_fortnox_update_setting', ...::update_setting) L30 (no nopriv = any logged-in user)
Bug: update_setting() L171:
  - L177 if(!current_user_can('manage_woocommerce')) self::error(); <-- NO return/die after
  - L182 self::verify_ajax_nonce(); (check_ajax_referer(...,false)->self::error())
  - error() L159 -> respond() L141 -> is_visitor_in_checkout() L119 returns TRUE when
    strpos(HTTP_REFERER, wc_get_checkout_url())!==false -> respond() returns early (NO wp_die)
  - control falls through to foreach L183: update_option($fortnox_*,$value) raw/unsanitized SINK
Exploit: logged-in customer POST admin-ajax.php, Referer: http://victim/checkout/,
  action=fortnox_update_setting&settings[fortnox_access_token_oauth2]=X&settings[fortnox_refresh_token]=Y
Impact: hijack store Fortnox accounting/PII sync tokens; same bypass -> logout_fortnox (creds wipe/DoS),
  process (invoice/order sync), bulk_action, check_license_key, save_org_number. mVDP IN (privesc+payment/PII).
## FINDING 2 (chained): stored XSS in admin settings
  inc/templates/settings.php:114/139 echo $field['custom_html'] raw; :135 <?=$field['value']?> raw.
  get_app_status_html() interpolates get_option('fortnox_connected_organization_number') no-escape.
  That option starts fortnox_ -> writable via FINDING 1 -> low-priv sets <img onerror> -> admin XSS -> takeover.
## FPs cleared: rce=1 (call_user_func on static field cb), poi=7 (no unserialize anywhere),
  2x hardcoded_ssrf (api-stage.wetail.io + whmcs verify.php constants), wp_remote_get($json->Url) is
  from trusted Fortnox API response. My-account PDF download properly nonce+ownership gated. promo AJAX dies.
  Hygiene note: ships pointing at staging endpoint + sslverify=>false on license check.
STATUS: HOLD for dynamic confirmation (engine3) — verify is_checkout()/referer match at admin-ajax time.
