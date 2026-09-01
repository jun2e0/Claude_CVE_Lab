# mVDP Round (seed 13989) — max-severity aggressive RCE hunt + chaining

**Mode:** mVDP `--include-scanned`. Per user (leaderboard shows mVDP RCEs exist): find ALL vulns at max severity and chain toward RCE. Lead auditor line-by-line, maximum aggression, verified reachability.
**Targets (10):** prevent-file-access, new-user-approve, ditty-news-ticker, post-duplicator, participants-database (re-pick, prior-hardened), wpappninja (re-pick, prior-FP), kadence-starter-templates, woocommerce-currency-switcher, icons-font-loader, contentstudio.
**Result:** **0 privilege-crossing RCE.** One genuine defense-in-depth weakness (icons-font-loader zip uploader) — admin-only-gated by its nonce. No unauth/low-priv RCE, no chain fabricated.

## Closest to a finding

**icons-font-loader 1.1.7 — arbitrary-file-type zip upload (admin-only-gated; hardening finding, KB 94ab7207b23ba69a).**
- `upload()` is on the **`init` hook (runs for everyone incl. logged-out)** with **NO `current_user_can`** — only `wp_verify_nonce($_POST['zip_upload_nonce'],'zip_upload_nonce')`.
- Post-extraction PHP check `scan_dir()` (class-zip-uploader.php:103) is an **incomplete blocklist**: `stripos($file,'.php') || in_array($ext,['php','htaccess'])` **misses `.phtml`** (no `.php` substring in `x.phtml`; ext `phtml` not listed), `.phar`, `.php7` — often PHP-executable under Apache; extraction lands in web-accessible `uploads/icons-font/`.
- **Why not exploitable across a boundary:** `zip_upload_nonce` is created ONLY via `wp_nonce_field()` on the `tools.php` submenu page gated by `manage_options`; WP nonces are unforgeable (need the NONCE salt) and uid/session-bound, so no non-admin/anon can obtain or forge one. Residual real risk: an admin importing a third-party font zip hiding a `.phtml` shell would silently deploy a webshell. Recommend `current_user_can` + an allowlist (woff/woff2/ttf/otf/eot/svg/css/json).

## Highest-surface targets — all gated

**woocommerce-currency-switcher (WOOCS) 1.5.1 — surface 642.25, unauth_critical=51 — hardened (engine count massively inflated).**
- Unauth nopriv AJAX (`woocs_convert_currency`, `..._get_custom_price_html`, `..._set_currency_ajax`, `..._rates_current_currency`, etc.): inputs `sanitize_text_field`/`sanitize_key`/`wc_clean`, used as **array keys into predefined `$currencies`**, numeric via `floatval`/`intval`, output `esc_html`/`esc_attr`. `WOOCS::escape() = sanitize_text_field(esc_html())` neutralizes SQL quotes (`'`→`&#039;`).
- Admin AJAX (`save_etalon`, `add_currencies`, `recalculate_orders`, smart-designer create/save/delete): `check_ajax_referer` + `manage_woocommerce`/`manage_options`. The 2 missing-capability handlers (`update_profiles_data`/`delete_profiles_data`) are gated by `woocs_wpnonce_geo` — created only on the admin settings page, so admin-only in practice.
- `ExchangeRateLimiter` unguarded `update_option` = **fixed option name** (`woocs_rate_floor`) + `wc_clean` value, fired only from admin settings save. `render_html`/`render_html_e` `extract($data);include $pagepath` use internal template paths (`pagepath` unset from `$data`) — not request-controlled.

**kadence-starter-templates 2.3.4 — admin-gated.** Import AJAX (`import_demo_data`, `install_plugins`, etc.) all go through `Helpers::verify_ajax_call()` = `check_ajax_referer` + `current_user_can('import')` (an admin-only cap). `Plugin_Upgrader->install()` additionally checks `install_plugins`. Template-library REST (20+ routes) + AI-events REST → `current_user_can('manage_options')`. No sub-admin path.

**new-user-approve 3.2.9 — admin-gated.** Approve/deny gated by `manage_options` + `check_admin_referer`. Invitation-code REST → `edit_users`. Invitation-code auto-approve requires an **existing admin-created code** (meta_query exact-match on the `invitation_code` CPT) — not forgeable/guessable. No self-approve / auth-bypass.

## Others (checked, clean/gated)
- **ditty-news-ticker** nopriv (`ditty_init`/`ditty_live_updates`): `check_ajax_referer('ditty')` + **published-status/`edit_post` access control** + `intval`/`esc_attr` + `edit_dittys` for editor mode.
- **participants-database / wpappninja**: re-picks, prior-hardened / prior-FP (see earlier round reports).
- **prevent-file-access / post-duplicator / contentstudio**: no unauth nopriv/`__return_true` sink, no request-reachable `unserialize`/`eval`/`move_uploaded_file` in the sweep.

## Verdict
Despite the leaderboard evidence that mVDP RCEs exist, this target set yielded none reachable across a privilege boundary: the biggest surfaces (WOOCS 642, kadence, new-user-approve) are sanitized/admin-gated, and the one real weak upload (icons-font-loader) is nonce-restricted to admins. The `.phtml`/`.phar` blocklist gap is a genuine vendor-hardening issue documented in KB. No chain fabricated.

**Hygiene:** static-only round — no plugin activated, no dynamic artifacts, baseline (0 active plugins) intact.
