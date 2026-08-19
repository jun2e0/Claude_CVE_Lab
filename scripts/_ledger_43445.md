# VDP round ledger — band 10k-200k, seed 43445 (2026-08-19) — RCE-FOCUSED

User delegated band choice, optimize for RCE. Chose 10k-200k. Chaining to RCE required.
Read path: 3 Wave-1 subagents completed + 5 inline + 12 finished inline (Wave-1 remainder terminated by session limit w/ progress notes; Wave-2 never launched — all finished inline as Claude engine1 to avoid re-spawn cascade).
Backstop non-zero: username-changer 20.75(POI3,df2,vh1); one-page-express 9.5(POI1,df1,vh1); action-scheduler 4.0(POI1,unser9); facebook-conversion-pixel(sweep13,NOGUARD2,nopriv6,ajax13); currency-switcher-woo 3.75(nonce1,extract1,nopriv1); temporary-login(sweep6,ajax6); surbma(sweep1).

## Final verdicts (20/20 read at Claude depth) — ALL NO FINDING (high-sev)
| # | slug | ver | verdict | basis / RCE-chain result |
|---|------|-----|---------|--------------------------|
| 1 | add-admin-css | 2.x | NO FINDING | c2c framework; unserialize($r['body']['plugins']) at c2c-plugin.php:361 is on WP's OWN outgoing update-check body (self-removal), not attacker data/remote response; __wakeup anti-POI guard present |
| 2 | button-visually-impaired | ? | NO FINDING | [bvi] shortcode; text attr esc_html (Bvi.php:54); static SVG |
| 3 | breadcrumb-trail | ? | NO FINDING | breadcrumb output lib; no nopriv/REST/admin-post/request sink |
| 4 | facebook-conversion-pixel | 2.6.0 | NO FINDING (low notes) | 4 nopriv handlers: woo_add_to_cart returns PUBLIC product data; capi/tiktok/reddit_event front-nonce-gated -> analytics-event SPOOFING only (tokens stay server-side, hardcoded FB/TikTok/Reddit dest = no SSRF, no data exposure); fca_pc option writes at :209 (deactivated_plugin hook) & :258 (version migration) = not unauth. No high-sev. |
| 5 | currency-switcher-woocommerce | 2.x | NO FINDING (low note) | nopriv get_exchange_rate_ajax (no nonce/cap): $server_override is a switch SELECTOR over fixed whitelist (coinbase/coinmarketcap/ecb...), NOT a URL; each fn builds HARDCODED host; currency params only in query string. => CWE-862 unauth fixed-dest outbound + sslverify=>false (LOW), not SSRF/price-manip/RCE. extract($args) internal. |
| 6 | username-changer | 3.2.9 | NO FINDING (low notes) | unserialize×2 = EDD updater maybe_unserialize on vendor-store response (not request; no gadget lib bundled); $_FILES CSV import = dead Pro code (never required/instantiated), in-memory fgetcsv (no webroot landing); change_username self-only + username_exists() blocks collision (no takeover/privesc). Vendor fail-open do_action dispatcher + hardcoded license UC-TEST-PRO-2026 both benign as shipped. |
| 7 | wordpress-database-reset | 3.25 | NO FINDING (low note) | reset funnels through DB_Resetter::reset() gated by wp_verify_nonce('reset_nounce') && current_user_can('administrator') (both block low-priv/CSRF/unauth); recreates admin from CURRENT admin inline (no setup window). CVE-2020-7047/7048 patched (3.15). Layer-1 assert_correct_code() compares two $_REQUEST fields = no-op DiD, real gate holds. |
| 8 | action-scheduler | latest | NO FINDING | WooCommerce task-queue lib; $_GET only in admin ListTable (orderby in_array whitelist, ID array_map absint + %s prepared, s sanitize_text_field), admin-page capped; unserialize×9 on internal DB store written by trusted code; scheduled callback hardcoded as_* (CLI branch). |
| 9 | dash-notifier | ? | NO FINDING | dashboard notice util; no request sink |
| 10 | one-page-express-companion | ? | NO FINDING | 3 wp_ajax (create_home_page/open_in_customizer/shortcode_refresh) + notifications all check_ajax_referer + current_user_can('edit_theme_options'); no `new $var` (grep 0); call_user_func($callback) callback is INTERNAL method param, $_REQUEST only absint post IDs; no non-vendor unserialize (POI axis FP) |
| 11 | cdn-enabler | ? | NO FINDING | CDN URL rewriter; call_user_func_array on internal multisite-iteration callback |
| 12 | jquery-updater | 4.0.0 | NO FINDING | jQuery re-register; settings form all disabled; Settings API (INLINE) |
| 13 | posts-in-page | ? | NO FINDING | [ic_add_posts] shortcode; post_status attr -> WP_Query but core enforces read_private_posts (anon=author0=none); NO $_GET/$_POST into args; author-placed |
| 14 | wp-force-login | 5.6.3 | NO FINDING | template_redirect -> wp_safe_redirect(wp_login_url($url)) (core urlencodes+same-host); REST auth-gated; no echo of URL (INLINE) |
| 15 | temporary-login | 1.3.0 | NO FINDING | create admin-only (nonce+manage_options), role hardcoded administrator; consume token=256-bit CSPRNG random_bytes(32)+site-token, fail-closed; RCE chain only downstream of holding admin/secret-link |
| 16 | minify-html-markup | 2.1.13 | NO FINDING | output-buffer minifier; settings manage_options+wp_verify_nonce, filter_var sanitized (INLINE) |
| 17 | classic-editor-addon | 4.4.2 | NO FINDING | Gutenberg-disabler; REQUEST_URI esc_url_raw+blocklist->wp_safe_redirect(admin_url); admin_init/activate_plugins gated (INLINE) |
| 18 | tutormate | ? | NO FINDING | OCDI config layer (registers ocdi/* filters); import page cap='import'; demo files local hardcoded paths; update_option in ocdi/after_import (post-admin-import) |
| 19 | surbma-magyar-woocommerce | ? | NO FINDING | WC tweaks; $_GET['hc-empty-cart'] empties OWN cart; product-settings save wp_verify_nonce; outputs esc_url/esc_js/esc_html/esc_textarea; hc-* shortcodes static; 200k LOC = cps-sdk vendor |
| 20 | tag-pages | 1.0.2 | NO FINDING | registers post_tag for pages; no input processing (INLINE) |

## RCE reachability (user ask): NO unauth/low-priv path to RCE.
POI candidates (action-scheduler internal store / username-changer vendor-updater response + dead Pro / add-admin-css WP's own outgoing body) all unserialize NON-attacker data, no request-reachable injection, no bundled gadget chain. No unrestricted upload (dead Pro + in-memory CSV). No dynamic include/`new $var`/request callback. Account/import/reset paths (temporary-login, tutormate, wordpress-database-reset) all admin-gated. Every chain dead-ends at a trust boundary.

## Low-severity observations (NOT high-sev; optional WPScan-low)
- currency-switcher-woocommerce: unauth get_exchange_rate_ajax = CWE-862 fixed-dest outbound / API-quota abuse + sslverify=>false.
- facebook-conversion-pixel: nopriv CAPI handlers allow front-end analytics-event spoofing (front-nonce).
- wordpress-database-reset: Layer-1 no-op security-code check (DiD).
- username-changer: vendor fail-open action dispatcher + hardcoded license bypass (dead/admin-only).

## Dynamic testing: NONE (0 confirmed). Lab: no target plugin activated. Fanout learning: even 7 concurrent subagents + heavy inline hit the session limit twice this session; finishing inline from progress notes remains the reliable path.
