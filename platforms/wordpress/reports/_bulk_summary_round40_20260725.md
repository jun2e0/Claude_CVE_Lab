# Round 40 — 1k–1M sample diagnosis (gated protocol)

- **Date:** 2026-07-25
- **Pool:** requested 10k–1M was **exhausted (0 unscanned)** in the high-risk categories; dropped the floor to 1,000
  → **16 slugs** left (the 1k–10k small-plugin slice): download-now-for-woocommerce, advanced-product-search-for-woo,
  ymc-smart-filter, qr-redirector, webappick-pdf-invoice-for-woocommerce, groovy-menu-free, elex-bulk-edit, bulk-editor,
  wonderplugin-video-embed, dashboard-widgets-suite, groovy-menu, page-generator, …
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 72 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 72 manual FP

## Outcome (first)

- **0 new packageable findings.** Every candidate resolved to false-positive / by-design / admin-gated on manual review.
- Several handlers *looked* ungated (missing `current_user_can`) but were reachable only by admins because the gating
  **nonce is minted only on a capability-gated screen** — the recurring "trace where the nonce is printed" check.
- **72 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The strong leads, and why they're clean

- **`ymc-smart-filter`** (authz=11) — the 11 admin AJAX handlers (`ymc_import_settings`, `ymc_delete_choices_posts`
  doing `delete_post_meta((int)$_POST['post_id'],…)`, etc.) verify only `wp_verify_nonce($_POST['nonce_code'], token_b)`
  with **no `current_user_can`** — but `token_b` is localized (`Load_Scripts.php:62/75`) **only** when
  `get_current_screen()->id` is `ymc_filters`/`edit-ymc_filters`, and that CPT sets
  `show_ui => current_user_can('manage_options')` (`Cpt.php:29`). Non-admins have no such screen → cannot obtain
  `token_b`. Effectively admin-only.
- **`groovy-menu-free`** (CVE-2019-16117 history) — `saveSettings`/`saveStyles` (`wp_ajax_` only) are gated by
  `wp_verify_nonce('gm_nonce_preset_save')` **and** `GroovyMenuRoleCapabilities::presetEdit()`
  (`current_user_can('groovy_menu_edit_preset*')` custom caps). The old unauth stored-XSS is patched.
- **`webappick-pdf-invoice`** — `generate_invoice` (`wp_ajax_` only) requires `is_user_logged_in` +
  `wp_verify_nonce('woo_invoice_ajax_nonce')` **and** an **ownership/role check**: a single `order_id` is allowed only
  for `administrator`/`shop_manager` **or** `get_current_user_id() === $order->get_user_id()`; bulk needs admin. No
  cross-customer invoice IDOR.
- **`download-now-for-woocommerce`** — the error-logs REST `file_get_contents`/`file_put_contents` have
  `permission_callback = current_user_can('manage_options')` + a `realpath()`+uploads-prefix traversal guard.
- **`qr-redirector`** — `header('Location: '.$url)` takes `$url` from the `qrcode` post's own `qr_redirect_url` meta
  (admin-set when creating the QR), **not** the request → by-design redirect, not open redirect.
- **`advanced-product-search-for-woo`** — the `nopriv` product search is `new WP_Query('s'=>esc_html(sanitize…))`
  (WP core handles the SQL) with `esc_html`'d output — no raw SQL, no XSS.

## Note (patterns — all already in memory)

Reinforces: a missing `current_user_can` is **not** a finding when the gating nonce is minted only on a
capability-gated screen (`show_ui => current_user_can` CPT screen; admin preset page) — always trace the nonce's mint
site; custom-capability wrappers (`presetEdit`/`groovy_menu_edit_preset*`) read as `guards=none` but are real
(class-8); a WooCommerce invoice/download handler with an `order->get_user_id()` ownership check is not IDOR; a
`nopriv` search built on `WP_Query('s')` is safe; a redirect to admin-set post-meta is not an open redirect. No new
pattern.

## Lab hygiene

No plugin installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 40: **5,703 findings · 343 confirmed · 7,713 false positives.** The high-risk category pools are now
largely exhausted across all install bands (10k–1M returned 0 unscanned; only 16 remained at the 1k floor). Every
handler that looked low-priv-reachable was gated by a capability-scoped nonce, a custom-cap wrapper, an ownership
check, or WP_Query. The session's confirmed win remains **blocks-for-shopengine 2.4.3 Contributor stored XSS** (R38).
