# mVDP Round (seed 6263) — RCE-chain hunt, lead-auditor line-by-line

**Mode:** mVDP `--include-scanned`. Goal: hunt High+ and chain toward RCE; escalate low→high by chaining. Lead auditor (me) drove all reading line-by-line (no subagent fan-out this round).
**Targets (10):** doofinder-for-woocommerce, yith-woocommerce-product-bundles, cf7-sms-extension, site-suggest, posts-data-table, acychecker, iteras, visibility-logic-elementor, all-in-one-facebook-like-widget, lazy-load-for-videos.
**Result:** **0 High+, 0 RCE chain.** One **Low** unauth info-disclosure (doofinder `/config`), below the mVDP CIA floor. No low-severity primitive leaked a secret or reached a sink that could be chained upward. No fabricated chain.

## Findings

**doofinder-for-woocommerce 2.17.0 — LOW (unauth info disclosure) + hardening note.**
- 5 REST feed endpoints (`product`, `custom`, `post_category`, `product_category`, `single-script`) register `permission_callback => __return_true` but enforce `Endpoints::check_secure_token()` inside the callback (HTTP `Doofinder-Token` header `!==` `doofinder_for_wp_token`, `exit(403)` on mismatch). `product_category` delegates to `Endpoint_Custom::custom_endpoint`, which token-checks at its top → also gated. So the scanner's "unauth=8" is a false-positive pattern (static `__return_true`, runtime token gate).
- `/doofinder/v1/config` (GET, `__return_true`, **no token check**) → returns platform+plugin **versions, wizard status, currency, languages**. Genuinely unauthenticated. **No secret** (verified the full `$config` array: no API key, no token, no search-engine hashid). → **Low** software-version fingerprinting; below mVDP measurable-impact floor. Not chainable (nothing sensitive leaked to escalate).
- `/doofinder/v2/index-status` (POST, `__return_true`) token-checks `param('token') !== Settings::get_api_key()` inside → effectively authenticated; low-impact (sets indexing notice) even if bypassed. Logs full request via `print_r` before the token check (minor log-write, dir protected by generated `.htaccess Deny`).
- Genuinely-unauth nopriv AJAX: `product_info` (publish-only public product data, no SQLi) and `add_to_cart` (nonce + absint) — clean.
- Non-`prepare`d `$wpdb` sites (`class-post.php:565`, `class-update-on-save.php:314`) use `esc_sql()` on internal int post-IDs / config meta names — not request-reachable.
- **Hardening recommendation:** use `hash_equals()` for the three `!==` token comparisons (feed token, index-status token). Practical exploitability of the timing side-channel is negligible for random secrets, so not a finding.

## Hardened (no finding)

- **yith-woocommerce-product-bundles 2.28.0** — 4 `wp_ajax_` (authed, no nopriv, `check_ajax_referer` + absint); `yith_wcpb_get_view` includes fixed view paths (`extract($args)` on internal compact arrays); no frontend request reflection (grep empty). engine `xss=5` were admin-view false positives.
- **site-suggest 1.3.9** — unauth `redirect_handler` (template_redirect) stores `HTTP_HOST+REQUEST_URI` as an `<a>` anchor into an option; **but** input is `sanitize_text_field` (strips `<>`) and the admin render is `wp_kses($item, true)` (post-context/empty allowed → strips `<a>`/event handlers; href scheme fixed to http/https) → **stored XSS defanged**. Destructive AJAX (delete revisions/drafts/trash/comments) are `wp_ajax_` + `stsgt_nonce` served only on the manage_options admin page → not sub-admin reachable.
- **iteras** — `paywall`/`selfservice` shortcodes emit `<script>document.write(Iteras.paywalliframe({…}))</script>`; `combine_attributes()` runs **`json_encode` on both keys and values** (quotes + slashes escaped → no `</script>` breakout, no JS injection). Safe.
- **acychecker** — raw `unserialize()` in `cms/cmsServices/User.php:39/46` operates on `wp_capabilities` usermeta / `wp_user_roles` option (WP-core-managed, not attacker-controlled); plugin has **no** nopriv/REST/unauth entry point. Code-smell, not a POI vuln.
- **cf7-sms-extension 1.3.6.1** — no `wp_ajax`/REST entry; `KMRouteManager::renderView` includes fixed dot-notation template names (`str_replace('.', '/')` neutralizes `..`); integrates via CF7 `wpcf7_before_send_mail`. No request-reachable LFI/sink.
- **posts-data-table 1.4.12** — frontend shortcode via `shortcode_atts` + WP_Query (no raw SQL from request); setup-wizard REST routes have capability `permission_callback`s.
- **visibility-logic-elementor / all-in-one-facebook-like-widget / lazy-load-for-videos** — surface 0.0; visibility-logic `maybe_unserialize` operates on ACF group `post_content` (internal); no unauth sink in the sweep.

## Verdict
RCE not reachable on this set: no request→`unserialize` POI (the two raw `unserialize` sites read core-managed data with no unauth entry), no unauth file-write-to-PHP, no arbitrary callback/include, no unauth SQLi. The one genuinely-unauth finding (doofinder `/config`) leaks only software versions → Low, below floor, not chainable. No chain fabricated.

Coverage note: doofinder / yith / site-suggest / iteras / acychecker / cf7-sms / posts-data-table were line-traced on their unauth+sink surface; the three 0.0-surface widgets got a sink sweep (grep), not exhaustive per-line read.

**Hygiene:** static-only round — no plugin activated, no dynamic artifacts, baseline (0 active plugins) intact.
