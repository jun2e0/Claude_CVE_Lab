# Round 27 — 5k–50k sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** `pick_targets.py` high-risk categories, 5,000 ≤ installs ≤ 50,000, unscanned → 30 slugs
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 154 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; all 154 manually adjudicated

## Outcome (first)

- **0 new packageable findings.** Every candidate across all 30 plugins resolved to false-positive or
  nil-impact on manual review. No submittable vulnerability this round.
- **1 genuinely-unauthenticated defect with no security impact** (`ultimate-social-media-plus`): an
  unauth AJAX writes an arbitrary value into one fixed option, but the value is only ever compared
  `=== 'hide'` and never reflected — a notice-visibility flag, so no stored XSS and no boundary crossed.
  Recorded, not packaged (honest severity = none).
- **154 candidates → manual false positive**, each with a written per-plugin reason in the KB.
- Recon bias this round leaned unauth/low-priv + high-impact sink (as requested, moderately). It correctly
  pulled the real unauth surfaces into T1/T2 for reading — they just turned out to be hardened or dead.

## T1 (full read, 5) — all clean

- **`gutenverse-form` v2.8.2** — the four "rest-open LFI" hits are `get_terms`/`get_posts` `'include' => $param`
  (an ID-list argument, **not** PHP `include()`). The two real unauth REST endpoints (`form/submit`, `form/init`,
  `permission_callback => __return_true`) are hardened: `wp_rest` nonce + per-field-type sanitizers in
  `filter_form_params` (`sanitize_text_field`/`sanitize_email`/`sanitize_textarea_field`/`floatval`/…, unknown
  types dropped) + upload extension-allowlist + `wp_handle_upload` + `gutenverse_is_svg_safe`. The CSV
  header-injection is `get_the_title()`-derived, admin-only, and modern PHP `header()` blocks CRLF. authz hits =
  compatibility/upgrader notice-close (nil).
- **`revisionary` v3.9.0** — all 20 dataflow-XSS are `<option <?php echo $current_option === '' ? 'selected' : '' ?>`:
  the echo emits a hardcoded `'selected'`/`''` from a comparison, never the tainted variable. authz =
  frontend/dashboard notice-dismiss (nil).
- **`smartcrawl-seo` v3.16.2** — LFI = uploaded `$_FILES` tmp read (config import) + `get_terms 'include'` arg.
  authz AJAX (`json_save_static_homepage_meta` etc.) go through `get_request_data()` which checks the nonce only,
  but `wds-onpage-nonce` is `wp_create_nonce`'d solely inside the `manage_options` SmartCrawl admin-settings JS —
  unreachable below admin. WPMU DEV.
- **`happyforms` v1.26.15** — 4 `echo($template)` are underscore JS templates / `additional_css` inside the WP
  Customizer (`edit_theme_options`, admin). Self-XSS at admin trust level.
- **`social-networks-auto-poster-facebook-twitter-g` v4.4.7** — 64 candidates, huge surface. The whole
  `nxs_snap_aj` AJAX router lacks a `current_user_can` gate but is protected by the `nxsSsPageWPN` nonce, which is
  **only emitted for `current_user_can('editor'|'administrator')`** (in `jsPostToFAV`, `wp_head`) or SNAP-specific
  caps (`wp_nonce_field` is cap-gated). So the settings-overwrite / object-injection / `call_user_func` sinks live
  inside an **Editor+ trust boundary** — not low-priv reachable.

## T2 (flow-slice, 10) — all clean

- **`media-library-plus` v8.3.8** *(strongest unauth lead)* — a dozen `wp_ajax_nopriv_` handlers, but every real
  one enforces `wp_verify_nonce(..., MAXGALLERIA_MEDIA_LIBRARY_NONCE)` + `current_user_can('upload_files')`
  (Author+). The authz-flagged `mlpp_create_new_ng_gallery` has **no PHP definition anywhere** — a dead
  registration (no-op). `upload_attachment` = nonce + `upload_files` + `wp_check_filetype_and_ext`.
- **`secure-copy-content-protection` v5.2.2** — results list-table SQL: `ORDER BY` via `sanitize_sql_orderby()`,
  `WHERE` via `absint()`, `IN()` list is DB-derived user_ids, table `esc_sql`'d, `get_results` uses
  `prepare($sql,$args)`. Admin results page.
- **`advanced-post-block` v2.2.2** — `apb_post_view` (nopriv) = public post-view counter (by-design nil);
  `apb_template_favorites` = subscriber favoriting a template (nil).
- **`betterlinks` v2.4.13** — SSRF host is fixed (`str_replace('{IP}', $ip, <constant api template>)`, host not
  attacker-controllable); `create/update_fbs_link` gated by `betterlinks_admin_nonce` (admin app) AND require
  `defined('FLUENT_BOARDS')`.
- **`ultimate-social-media-plus` v3.7.3** — OAuth `file_get_contents('php://input')` (std lib pattern);
  `sfsi_plus_default_hide_admin_notification` = the unauth nil-impact flag noted above.
- **`wp-event-manager` v3.4.1** — `wpem_save_installation_settings` nonce minted only on the `manage_options`
  setup wizard; writes date/time-format strings (sanitized, nil). deactivation = feedback; writepanels XSS =
  event-CPT admin editor.
- **`advanced-coupons-for-woocommerce-free` v4.7.4** — `wp_remote_get` to a fixed AC coupon-templates server base
  + hardcoded `.json` path; all REST routes use `get_admin_permissions_check`.
- **`easy-mcp-ai` v1.7.10** — OAuth `error_response` redirects only to a `redirect_uri` that already passed
  validation (`invalid_redirect_uri` takes the render-error / no-redirect branch); query args URL-encoded via
  `build_query_url` → no open-redirect / header CRLF.
- **`advanced-woo-labels` v2.48** — `call_user_func_array($callback,…)` where `$callback` is validated against the
  `AWL_Admin_Options::include_rules()` allowlist (must equal a defined rule callback) + nonce + admin — not an
  arbitrary callable.
- **`duplicate-post-page-menu-custom-post-type` v3.0.1** — `ppmc_remove_rating` = dismiss the rating nag (nil).

## T3 (recon + spot-check, 15)

- Spot-checked: **`social-media-feather`** (`smf_ajax_hide_review` = hide review nag, nil) and **`quiz-maker`**
  (results list-table `LIMIT` uses `get_items_per_page()`/`get_pagenum()` ints; `ORDER BY` via
  `sanitize_sql_orderby`; `WHERE` nonce-gated; admin submenu). Both clean.
- Remaining 13 auto-suppressed, manual FP recorded.

## New FP patterns learned (added to memory)

- **`get_terms`/`get_posts` `'include' => $param`** trips the taint engine's `include/require` sink because the
  array key is literally `include` — it is an ID-list arg, never PHP file inclusion.
- **"handler unresolved" from engine4 can mean the method does not exist** (dead `add_action` registration) → a
  no-op, not an unauth finding. Verify the callback is actually defined before treating guards=none as real.
- **Role-gated nonce emission**: a nonce printed inside a `current_user_can('editor'|'administrator')` block (not
  just on an admin page) effectively gates an otherwise cap-less AJAX router to that role — extends the existing
  "where is the nonce minted" discriminator.

## Lab hygiene

No plugin was installed to the live target this round (static review only). The round-26 `quick-adsense-reloaded`
hands-on install and `rt_solace_authz_verify_helper.php` remain as the user left them.

## Cumulative

KB after round 27: **5,698 findings · 340 confirmed · 5,140 false positives.** ~30 new plugins scanned. A fully
quiet round: the unauth/high-impact bias surfaced the right code to read, and manual review confirmed each real
unauth entrypoint was either hardened, dead, or nil-impact — no inflation.
