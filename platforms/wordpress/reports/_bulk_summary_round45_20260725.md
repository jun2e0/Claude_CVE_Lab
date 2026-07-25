# Round 45 — whole-directory (--all) + engine2

- **Date:** 2026-07-25
- **Pool:** `pick_targets.py --all --browse updated --random --min 1000 --max 50000` → 30 slugs
  (newsletters-lite, ecab-taxi-booking-manager, nowpayments/novalnet/ikhokha/ry payment gateways, if-so, themebeez-toolkit,
  header-and-footer-script-adder, repeater-for-gravity-forms, desktop-mode, …)
- **Recon:** engine0/1b/4 + engine2 (semgrep) — 156 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 156 manual FP

## Outcome (first)

- **0 new packageable findings.** The two biggest surfaces — a 146-surface mature newsletter plugin and a taxi-booking
  plugin with many `nopriv` handlers — had their high-value leads (unauth LFI, unauth API, unauth upload) all gated on
  manual review.
- **156 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The big surfaces, and why they're clean

- **`newsletters-lite`** (Tribulant / wp-mailinglist, **surface 146, 108 candidates**) — the scary-looking leads are all
  gated:
  - `wp_ajax_nopriv_newsletters_api → api_init()` requires a valid **API key** (`hash_equals($api_key, $data->api_key)`,
    `wp-mailinglist-api.php:39`) — not unauth-exploitable without the site secret.
  - `include($filefull)` / `require_once($filefull)` are the plugin's **internal MVC view renderer**
    (`render()`: `$filepath = plugin_base/views/$folder`, internal view names) + a `vendor()` class loader (fixed
    `vendors/` dir + class name) — **not request-controlled** paths.
  - The `tracking_image_file` upload is an admin settings-save with a **png/jpg/gif** extension + MIME allowlist.
  - The many `echo esc_html_e($_POST[...])` admin form fields are **`esc_html`-escaped**; the `nopriv` `wpmlsubscribe`/
    `managementsubscribe` are the by-design public subscribe endpoints. The high surface is a large admin UI, not
    exploitable sinks.
- **`ecab-taxi-booking-manager`** — `load_get_details_page` (`nopriv`) `include`s a **hardcoded** template
  (`MPTBM_Function::template_path('registration/get_details.php')`) — no LFI; `mptbm_disable_field` (registered `nopriv`)
  checks `current_user_can('manage_options')` **inside** → admin-only; `@unserialize` uses `allowed_classes => false`
  (no object injection); the `nopriv` `submit_review_guest` / transport-search are by-design public booking-flow handlers.
- **`header-and-footer-script-adder`** — injecting header/footer scripts is the plugin's **by-design** admin feature
  (`manage_options`); the output is the admin's own configured content.

## Note (patterns)

Reinforces: a large candidate count is usually a **big admin UI**, not many bugs — the LFI/upload/API leads are what
matter, and here they were API-key-gated, internal-MVC-render, extension-allowlisted, or `manage_options`-checked-inside
(a `nopriv` registration is neutralized by an in-body `current_user_can`). `@unserialize(..., ['allowed_classes'=>false])`
is safe. No new pattern.

## Lab hygiene

No plugin installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 45: **5,708 findings · 343 confirmed · 9,366 false positives** (crossed 9k FP). Second whole-directory
random round with engine2 — big surfaces, all gated. The session's confirmed win remains **blocks-for-shopengine 2.4.3
Contributor stored XSS** (R38).
