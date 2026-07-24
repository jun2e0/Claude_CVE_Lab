# Round 31 — 5k–50k sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** `pick_targets.py` high-risk categories, 5,000 ≤ installs ≤ 50,000, unscanned → **16 slugs**
  (the in-band unscanned pool is depleting after rounds 27–30; only 16 fresh targets remained)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 60 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 60 manual FP

## Outcome (first)

- **0 new packageable findings.** Every candidate resolved to false-positive or nil-impact on manual review.
- The top red-flag (`theme-editor`, a theme/plugin file editor = RCE by design) is properly admin-gated.
- **60 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The strong leads, and why they're clean

- **`theme-editor`** — `mk_theme_editor_theme_files` (the `fopen('w+')` file write) is gated by
  `wp_verify_nonce('ms_theme_editor')` + `current_user_can('manage_options')` + `is_admin()`, with a
  `strpos($path,'..')` traversal block and restriction to `WP_PLUGIN_DIR`/`get_theme_root()`. An admin-only,
  traversal-guarded file editor (equivalent to WP's built-in editor). SSRF/echo candidates are also authed-admin.
- **`wp-hide-security-enhancer`** — `login_captcha` `call_user_func($option_args['validation'], …)`: the callback
  comes from the plugin's `_get_captcha_options()` config (not the request), the argument is alphanumeric-sanitized
  POST, and it runs in the admin module-settings save flow. Not an arbitrary callable.
- **`woocommerce-ajax-filters`** — `color_listener`/`ajax_include_exclude_list` (`wp_ajax_`, login-only) echo the
  `color_ajax` template, but `$_POST['type']` is only used in `== 'color'/'image'` **comparisons** (the echoed
  value is a hardcoded translated string) and `$_POST['br_product_filter']` resolves to DB taxonomy **term names**
  (`$term->name`), not raw reflection → no reflected XSS. The wizard `call_user_func` is nonce+admin.
- **`wp-members`** — the nav-menu-walker XSS renders admin-configured `Appearance > Menus` items on the frontend
  (admin-set titles/attributes); the SQLi is on the admin user-management screen.

## Note: recurring pattern reinforced

`call_user_func($x, …)` where `$x` is a **config/allowlist value** (not request-derived), and taint hits where a
request variable is only **compared** (`== 'color'`) rather than echoed, are the two dataflow-engine over-reports
this round — both already in memory. File editors (`theme-editor`) are the perennial "RCE by design, but
admin-gated" class: the finding only exists if reachable below `edit_themes`/`manage_options`, which it wasn't.

## Lab hygiene

No plugin was installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 31: **5,699 findings · 341 confirmed · 6,098 false positives.** ~16 new plugins scanned (pool
depleting). Another quiet round; the unauth/high-impact bias correctly prioritized the file-editor and captcha
`call_user_func` leads for reading, and manual review confirmed each was admin-gated or config-driven — no
inflation.
