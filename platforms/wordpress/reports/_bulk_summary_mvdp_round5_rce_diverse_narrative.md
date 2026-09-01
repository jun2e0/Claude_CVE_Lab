# mVDP Round (seed 32592) — RCE hunt with diverse techniques, lead-auditor line-by-line

**Mode:** mVDP `--include-scanned`. Per user: hunt High+/RCE, **try diverse techniques & payloads, don't conclude after one attempt, use web/knowledge**. Lead auditor drove all reading; verified hypotheses rather than assuming.
**Targets (10):** wpappninja, mail-mint, simply-rets, disable-meta-box-resizing, 3d-viewer, convertkit, blocksy, taxonomy-chain-menu, under-construction-page, woocommerce-pay-for-payment.
**Result:** **0 High+, 0 RCE, 0 confirmed.** Multiple leads chased with varied techniques to a definitive negative. Two documented near-misses / hardening notes. No chain fabricated.

## Techniques applied (per user's "diverse methods" directive)
- **POI gadget reasoning** — traced every `maybe_unserialize`/`unserialize` to its data source; distinguished "unserialize runs before is_array-reject" (magic methods fire regardless) from actual reachability.
- **Attribute-injection XSS** — tested whether `sanitize_textarea_field`/`esc_html` outputs allow `'`-breakout without needing `<>`; **verified `esc_html` uses `ENT_QUOTES`** (encodes both quotes) rather than assuming.
- **Magic-hash / loose-compare** — flagged `!=` token compares (BounceHandler).
- **WP_Query `orderby` SQLi** — checked request→WP_Query orderby (core `parse_orderby` whitelist blocks it).
- **Dead-code detection** — the seo.php meta-XSS block is under `if (... && 1<0)` = never runs.
- **Capability-mapping** — didn't stop at "admin AJAX"; read `PermissionManager` to confirm `mint_*` caps go only to `administrator`.

## Key targets

**wpappninja 11.80 (surface 200.5, xss=66, high_risk=8) — no genuine finding.** Every high-confidence engine candidate was a false positive:
- `seo.php:77-86` meta-tag XSS (`$scheme://$uri` unescaped) → entire block gated by `if (get_wpappninja_option('smartbanner')=='1' && 1<0)` → **dead code**.
- `deeplinking.php:171/207/218` "header injection" → actually `setcookie()` (PHP CRLF-safe) with a 2-char lowercased locale / `$_SERVER['HTTP_*']` (web-server CRLF-stripped).
- `appify.php:542` → `md5($_SERVER['REQUEST_URI'])` (hex only).
- Unauth auth handlers `wpmobileapp_reset_password` / `create_account` (init): nonce-gated; register uses `wp_create_user` (default subscriber role — no priv-esc); error messages are fixed strings (no reflected XSS). SDK-update handlers nonce-gated option toggles. All `$wpdb` sinks `->prepare`'d; `query_posts("p=$id")` int-cast. The xss=66 are admin-option echoes = admin self-XSS.

**mail-mint 1.31.0 (surface 39.5) — hardened; 2 notes.** Rich POI surface, all resolved:
- **Unauth `mint-form-submit`**: fields via `parse_str` (no unserialize); `group_ids` via `decode_group_ids(FormModel::get($id)['group_ids'])` = **admin-config DB value**, not submission data. No unauth POI.
- **`decode_group_ids` anti-pattern (note, KB af9ff73225efbe83):** docblock claims "objects rejected to prevent injection", but `maybe_unserialize($raw)` fires magic methods *before* the `is_array` reject — an ineffective POI guard. Harmless here (admin source), but the pattern is worth flagging wherever `$raw` is request-reachable.
- **Direct POI `CampaignEmailController::create_new_campaign_email` `maybe_unserialize($params['json_data'])`**: route gated by `mint_*` cap → `PermissionManager` grants `mint_*` **only to `administrator`** → admin-only + REST cookie-nonce → no privilege crossing.
- Unauth `__return_true` frontend endpoints: UnsubscribeSurvey resolves contact by **hash** (no IDOR), reason is `sanitize_key` + whitelist (`is_valid_reason`); BounceHandler token-gated (uses `!=` — hardening note). No sink.

**simply-rets 3.2.9 — hardened.** `wp_ajax_nopriv_update_int_map_data`: nonce (`sr_map_ajax_action`) + `map_deep(sanitize_text_field)`; params proxied to the external SimplyRETS MLS API (fixed host), not local SQL.

**taxonomy-chain-menu — hardened.** `wp_ajax_nopriv_taxonomy_chain_menu`: request → `sanitize_textarea_field`; data attributes rendered with `esc_html` (**ENT_QUOTES** → single-quote-safe); request-derived `label`/`label_before` land in element-text context (tag-stripped); `generate_post_select` feeds request `orderby`/`order`/`post_type`/`term_id` into **WP_Query** (core-sanitized, whitelist orderby). `filter_label` `call_filter_*` triggers only already-registered hooks (not arbitrary functions) — low impact.

**3d-viewer / convertkit / blocksy / under-construction-page / woocommerce-pay-for-payment / disable-meta-box-resizing** — no request-reachable `unserialize`/`eval`/`move_uploaded_file`, no unauth `__return_true`/nopriv sink in the sweep. (3d-viewer renders media-library attachments, not a custom uploader.)

## Verdict
No RCE reachable. Every POI candidate resolved to an admin-config data source or admin-only capability *before* the sink; the unauth XSS candidates were dead code, `esc_html(ENT_QUOTES)`-protected, tag-stripped-text, or WP_Query-core-sanitized. No candidate had an open reachability question that a dynamic test would settle (unlike prior blocks-for-civicrm KSES case) — reachability was determinable statically. No chain fabricated.

**Hardening notes surfaced:** mail-mint `decode_group_ids` ineffective-POI-guard pattern (KB'd); mail-mint BounceHandler `!=` (use `hash_equals`).

**Hygiene:** static-only round — no plugin activated, no dynamic artifacts, baseline (0 active plugins) intact.
