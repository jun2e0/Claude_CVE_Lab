# mVDP Round (seed 5375) — importer/uploader RCE hunt (pattern-targeted)

**Mode:** mVDP `--include-scanned`. Priority per prior-round lesson: file uploaders + weak extension blocklists + nonce-exposure scope; importers (file/plugin/media write). Lead auditor line-by-line, aggressive, verified reachability.
**Targets (10):** login-lockdown, acknowledgify, document-library-lite, astra-sites, product-size-chart-for-woo, travelfic, panorama (re-pick, clean), pojo-accessibility, popular-products-block (re-pick, hardened), analogwp-templates.
**Result:** **0 RCE, 0 confirmed.** Highest-value importer (astra-sites) and the unauth document library (document-library-lite) both properly gated. No chain fabricated.

## astra-sites 4.7.5 (surface 100.5, importer) — hardened
Millions of installs; probed the import/API-proxy surface (historical CVE class):
- Batch import handlers (`import_sites`, `import_blocks`, etc.): `check_ajax_referer('astra-sites')` + `current_user_can('manage_options')`, except `import_sites`/`import_blocks` which are `edit_posts` — but those only take an `absint($_POST['page_no'])` and **sync the template catalog from Astra's fixed cloud API** (no attacker URL, no injection).
- `api_request` (`edit_posts`): `$url` is `sanitize_text_field`'d and **appended to a fixed host** — `get_api_domain().'/wp-json/wp/v2/'.$url` (attacker controls only the path suffix, not the host) — then `wp_safe_remote_get()` (WP SSRF guard blocks internal IPs). Dynamic `apply_filters('astra_sites_api_request_'.$url, …)` only triggers already-registered hooks (no arbitrary call). Not SSRF.
- `elementor_process_import_for_page` (`edit_posts`): fetch URL is Astra-domain or an option value, validated by `astra_sites_is_valid_url` + `wp_safe_remote_get`; writes are specific options (`elementor_load_fa4_shim`) + the target post's `_elementor_data`. No arbitrary file write / SSRF / RCE.

## document-library-lite 1.3.0 — hardened (unauth access-controlled)
Unauth `wp_ajax_nopriv_dll_load_posts` / `dll_load_grid`:
- Nonce-verified; config loaded from a server-stored `table_id`/`grid_id` (`Config_Builder::retrieve`), not attacker args.
- **Explicit access control:** `if (! is_user_logged_in()) { $args['status'] = 'publish'; }` → unauth users can only see published documents; authenticated non-publish requests require `edit_posts`. No private-document leak / IDOR.
- Query is **WP_Query** with `post_status` validated against a whitelist (`publish/pending/draft/future/any`) and `doc_category` → `tax_query` (core-safe). No raw SQL.

## Others (checked, gated/clean)
- **analogwp-templates / pojo-accessibility**: SVG upload via `wp_handle_upload_prefilter` (standard media flow → `upload_files` cap, author+) with an SVG **sanitizer** (`Allow.php` / `svg-sanitizer.php`) before `file_put_contents`. Author-gated + sanitized; not an unauth/low-value XSS worth chaining.
- **product-size-chart-for-woo** (authz=2): no unauth `nopriv`/`__return_true`/upload sink in the sweep.
- **travelfic / login-lockdown / acknowledgify**: no request-reachable `unserialize`/`eval`/`move_uploaded_file`, no unauth sink in the sweep.
- **panorama / popular-products-block**: re-picks, prior-clean/hardened.

## Verdict
The pattern-targeted hunt (uploaders + importers) found the biggest importer (astra-sites) uses `wp_safe_remote_get` + capability checks throughout, and the unauth document library enforces publish-only + WP_Query. The SVG uploaders are author-gated + sanitized. No unauth/low-priv RCE, no arbitrary file write reachable below admin, no chain fabricated.

**Hygiene:** static-only round — no plugin activated, no dynamic artifacts, baseline (0 active plugins) intact.
