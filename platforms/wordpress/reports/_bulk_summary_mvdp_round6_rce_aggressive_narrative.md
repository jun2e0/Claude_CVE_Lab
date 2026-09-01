# mVDP Round (seed 24105) — aggressive RCE hunt (XSS→CSRF chaining, non-admin sinks)

**Mode:** mVDP `--include-scanned`. Per user: RCE goal, be aggressive/persistent, chain XSS→CSRF, target non-admin-gated sinks. Lead auditor line-by-line; verified defenses rather than assuming.
**Targets (10):** parallax-section, participants-database, download-monitor-integration-for-woocommerce, themarketer, geeky-bot, wp-meta-data-filter-and-taxonomy-filter, wpshapere-lite, virtue-toolkit, gutenify, modula-photoblocks-gallery-migrator.
**Result:** **0 High+, 0 RCE, 0 confirmed.** Two known-vulnerable-class plugins (participants-database, wp-meta-data-filter) aggressively probed on their historical CVE vectors — all patched in these versions. No chainable XSS surfaced. No chain fabricated.

## participants-database 2.7.8.5 — hardened on all historical vectors
Known plugin for SQLi / arbitrary-file-upload / stored-XSS CVEs; probed each:
- **Unauth file upload** (`PDb_File_Uploads`, reachable via unauth `[pdb_signup]`): extension whitelist (`is_allowed_file_extension`), and the filename is **reconstructed with all base-name dots replaced by `-`** (`preg_replace('#\.#','-',$matches[1]).'.'.$ext`) → `shell.php.jpg` becomes `shell-php.jpg` → **double-extension bypass defeated**. Image fields additionally require `getimagesize` validation. Default allowed types are images/docs (php only via admin misconfig of `allowed_file_types`).
- **Unauth list-filter SQLi** (`wp_ajax_nopriv_pdb_list_filter` → `PDb_List_Query`): every injection point whitelisted/escaped — ORDER BY column via `PDb_Form_Field_Def::is_field()` (real DB field whitelist); WHERE field via `array_key_exists($field, Participants_Db::$fields)`; operator via `_sanitize_operator()` (fixed switch → LIKE/NOT LIKE/<>/=/>/<); value via `esc_sql()` / `esc_sql($wpdb->esc_like())`.
- **Stored XSS in record fields**: displayed via `wp_kses($value, allowed_html('post'/'form'))` → scripts/event-handlers stripped. Not chainable to a contributor/admin XSS.

## wp-meta-data-filter-and-taxonomy-filter 1.3.9 — hardened
Two unauth AJAX (`mdf_encode_search_get_params`, `mdf_get_ajax_auto_recount_data`) + many raw-looking `$wpdb->query`/`get_results`:
- The plugin ships a **correct custom prepare** — `MDTF_HELPER::mdf_prepare()`: quotes `%s`, and `mdf_escape_sql` maps string→`$wpdb->_real_escape`, int→`intval`, float→`floatval`. All data-bearing queries (range min/max, stat-buffer INSERTs, value lookups) use it with typed args → escaped.
- Reflection query uses real `$wpdb->prepare` + `esc_like`. Cache-clear AJAX gated by `manage_options` + `check_ajax_referer`.
- The one raw concat (`ext/utilities.php:12` `post_type='{$post_type}'`) is **neutralized by `esc_html()`** applied before it — quotes become `&#039;`, so no breakout (and it's an authed admin utility).
- **Pattern flagged (not a finding):** `mdf_prepare` positional `%N$s` placeholders are NOT auto-quoted by its regex (only `%s` is), so identifiers are placed unquoted (`FROM %1$s`) and `_real_escape` alone would NOT stop injection if request data ever reached an unquoted `%N$s` — but every current `%N$s` arg is an internal constant (`$wpdb->posts`, hardcoded meta_keys). Latent, not reachable.

## Others (unauth surfaces checked, clean)
- **download-monitor-integration** `wp_ajax_nopriv_dlm_woo_lock_modal`: `absint($_POST['download_id'])`; modal content from DB, title fixed → no reflection.
- **themarketer** nopriv trackers (`mailpoet`/`add_to_cart`/`wishlist`): read request only to `FILTER_VALIDATE_EMAIL` / piggyback existing WC actions; no SQL/output sink.
- **virtue-toolkit** `wp_ajax_nopriv_cmb2_oembed_handler`: bundled CMB2 framework handler (mature lib).
- **geeky-bot / gutenify / parallax-section / wpshapere-lite / modula-photoblocks-gallery-migrator**: no request-reachable `unserialize`/`eval`/`move_uploaded_file`, no unauth `echo $_REQUEST`, no `__return_true` sink in the sweep.

## Verdict
Aggressive probing of two known-vulnerable-class plugins found their historical CVE vectors all patched (participants dots→dash upload defense + 4-point filter whitelist; wp-meta-data-filter's correct custom prepare). No unauth SQLi/RCE/file-write, and no XSS reachable at any privilege that would justify a CSRF chain. No chain fabricated.

**Hygiene:** static-only round — no plugin activated, no dynamic artifacts, baseline (0 active plugins) intact.
