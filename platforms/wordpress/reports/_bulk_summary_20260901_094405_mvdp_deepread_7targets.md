# mVDP Round 20260901_094405 — Deep-read pass on the 7 non-top targets (RCE-chain hunt)

Companion to `_bulk_summary_20260901_094405_mvdp_rce_hunt_narrative.md`. The earlier pass deep-read the top-3 (accessibility-checker, contextual-related-posts, fluent-security) and only *swept* the other 7 (recon subagents were killed by a rate-limit). Per user request, I then **line-by-line read all 7 myself**, same goal: hunt High+ and chain toward RCE; escalate low-severity by chaining.

**Result: all 7 HARDENED. No High+, no RCE chain, no chainable low-severity primitive.** Every unauth/low-priv path is properly gated. No fabricated chain.

## Per-target line-by-line verdict

**1. acymailing 11.0.4 — HARDENED (largest unauth surface this round).**
- Dispatch: back router (`wp_ajax_acymailing_router`) enforces `auth_redirect()` + `acym_hasBackofficeAccess()`; front router (`wp_loaded`, `page=acymailing_front`) dispatches only `publicFrontTasks` per controller (ACL in `AcymController::call`).
- Unauth front tasks read end-to-end: `Fronturl::click` (all IDs `acym_getVar('int',…)`), `Frontservices::sendinblue` (gated by `hash_equals` webhook secret; JSON values `intval`'d), `Frontusers::exportdata` (nonce + `identify(userId,userKey)` token; zip named by server-resolved `$user->id`), subscribe/save paths use the int-cast class DB layer.
- `autologin` (init, unauth `?autoSubId=&subKey=`): `acym_verifyAutologinToken` = HMAC-SHA256(`subId|timestamp`, subscriberKey+siteSalt) + `hash_equals` + expiry, **and explicitly blocks `manage_options` accounts** → not even a subscriber-ATO without the per-user key.
- SQL string-concatenation sinks exist only in privileged `back/` code (Security.php DDL, Scenario*/Campaign* internal IDs). No unauth file-write / `unserialize` / include. Admin thumbnail/export `file_put_contents` = capability-gated (low VDP value).

**2. advanced-woo-labels 2.50 — HARDENED.** 5 `wp_ajax_awl-*` (all authed, no nopriv) + 2 display shortcodes. The RCE-looking `call_user_func_array($callback,…)` (`class-awl-admin-ajax.php:170`) is triple-gated: `check_ajax_referer` + `current_user_can('manage_options')` + **callback allowlist** (must equal a `choices.callback`/`suboption.callback` from the rules config; arbitrary rejected). No `unserialize`. Other `call_user_func` sites are `get_rule_{$type}`/`get_field_{$type}` dispatch on config-defined types.

**3. foogallery 3.2.6 — HARDENED.** All `wp_ajax_*` authed (no nopriv). `ajax_import_galleries` = `manage_options` + nonce. Remote-image import `wp_handle_sideload` (`includes/functions.php:2367`) validates: detected MIME → **image-only extension allowlist** → `wp_check_filetype_and_ext` → filename forced to detected image ext (no arbitrary/PHP upload). Gutenberg REST route requires `edit_posts` (read galleries).

**4. pofily-woo-product-filters — HARDENED.** 3 `wp_ajax_viwcpf_*` all `check_ajax_referer` + capability (`edit_products`/`edit_post`/`manage_options`). Frontend filter (shortcode + query) builds SQL via `WP_Meta_Query`/`WP_Tax_Query->get_sql()` (WP core) + `$wpdb->prepare` for the price range; chosen filters come from `WC_Query::get_main_{tax,meta}_query()` (WC-parsed), not raw request concatenation. `orderby` only flows into `add_query_arg` for a link (wc_clean'd). No raw SQLi.

**5. redis-woo-dynamic-pricing — HARDENED.** Only nopriv event `viredis_get_dynamic_price_html` is `check_ajax_referer('viredis_nonce')`-gated; `product_id`→`wc_get_product`, `qty`→`(float)`, output via `wc_price`/`get_price_html` (escaped). No SQL concat, no raw echo.

**6. trusted-shops-easy-integration-for-woocommerce 2.0.6 — HARDENED.** `admin_post_ts-download-order-export` = `current_user_can('manage_woocommerce')` + nonce + filename must start with `ts-order-export` (suffix `wc_clean`'d) → no path traversal; order export is data the shop-manager already has. Outbound URLs hardcoded (etrusted.com) → no SSRF. AJAX events authed.

**7. knowledgebase 3.1.3 — HARDENED.** Only nopriv handler `wzkb_live_search`: `$_POST['s']`→`sanitize_text_field`→WP_Query `s`, `product_id`→`absint`→tax_query term_id, JSON output of publish-only titles/links (no SQLi/XSS). `maybe_unserialize` appears only in admin `importers/` (import capability + trusted-plugin data = admin-gated POI, low VDP value); `call_user_func` sites are config-driven settings sanitize callbacks.

## Overall
Across both passes this mVDP-curated set (10 plugins) is uniformly mature and security-conscious: unauth paths gated by nonce/HMAC/int-cast/WP_Query, admin paths by capability + callback allowlists, uploads validated to image mimes. The RCE goal was not reachable — no request→`unserialize` POI sink, no unauth file-write-to-PHP, no arbitrary callback, and auth surfaces verify tokens. No low-severity primitive worth chaining surfaced. **No finding fabricated.**

Honest residuals worth a future look (all admin-gated → low VDP value, noted for completeness): knowledgebase importer `maybe_unserialize` (needs admin + a POP gadget), acymailing back-office `file_put_contents` export/thumbnail paths.

**Hygiene:** static-only; no plugin activated, no dynamic artifacts, baseline (0 active plugins) intact.
