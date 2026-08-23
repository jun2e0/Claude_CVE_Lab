# taboola-pixel v1.1.8 — OUT OF SCOPE (admin self-XSS only)
Real bug: esc_js() misused in UNQUOTED JS numeric context at includes/header.php:29
  (account_id echoed into wp_add_inline_script on wp_head, unauth-visible). Payload
  `1};alert(document.cookie);({x:1` survives esc_js (no quotes/angle brackets needed).
BUT all writers of taboola_pixel_settings[account_id] require manage_options + nonce:
  tabpx_install/uninstall_account_id (settings.php:95/114), Settings API options.php.
  No nopriv, no CSRF path. => admin self-XSS, no boundary crossed. Not mVDP-qualifying.
  Vendor hardening note only (line 39 sibling sink is safe: single-quoted).
Rest clean: cart/event fragments use (int) + wp_json_encode(JSON_HEX_TAG|AMP); no
  $wpdb/eval/unserialize/SSRF (outbound hosts hardcoded).
