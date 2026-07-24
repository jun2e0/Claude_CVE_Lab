# Round 33 — 10k–200k sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** `pick_targets.py` high-risk categories, 10,000 ≤ installs ≤ 200,000, unscanned → 30 slugs
  (wpdiscuz, wp-job-manager, everest-forms, download-monitor, tenweb-speed-optimizer, webappick-product-feed,
  fluent-crm, secure-custom-fields, …)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 136 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 136 manual FP

## Outcome (first)

- **0 new packageable findings.** Every candidate resolved to false-positive or nil-impact on manual review.
- The unauth/high-impact bias surfaced genuine `nopriv` handlers, `call_user_func` clusters, and form uploads —
  each was config-callback dispatch, token-gated, or a by-design (recently CVE-hardened) public feature.
- **136 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The strong leads, and why they're clean

- **`tenweb-speed-optimizer`** (authz=13, unauth=1) — the admin `two_*` AJAX are gated by a WP nonce **or a stored
  one-time token** (`get_option('wp_two_nonce_*') === $_POST['nonce']`) plus `check_admin_capabilities()`; the
  unauth `two_init_flow_score`/`two_activate_score_check` require that stored token and only run benign PageSpeed
  score checks; the `call_user_func` at `OptimizerUtils:1646` is a `map_deep($value, $callback)` utility (callback
  plugin-supplied). engine4 missed the token/custom-cap wrapper (class-8).
- **`wpdiscuz`** — `wpdUserRate` (`nopriv`) is the by-design public post-rating feature, **already hardened for
  CVE-2025-68997** (rate-limit first) + `validateNonce` + rating clamped 1–5 + `validatePostAccess`, writing only
  the aggregated `POSTMETA_POST_RATING` for accessible posts (not arbitrary meta).
- **`everest-forms`** — the `move_uploaded_file` is the entries-import: **csv-only** extension check **and** a
  hardcoded destination filename `import_entries_data.csv` (no user filename/extension) → no arbitrary upload; the
  import-export LFI reads the admin-uploaded file; `settings-api` `call_user_func` is a field-sanitizer callback
  from config.
- **`wp-job-manager`** — the 6 `call_user_func` in `abstract-wp-job-manager-form.php` are form-field
  sanitizer/validator callbacks resolved from the field-definition config, not request-controlled callables.
- **`webappick-product-feed`** — `maybe_unserialize` source is `get_option`/`get_post_meta` feed config;
  file ops operate on the plugin's own generated feed files.

## Note (pattern reinforced, added to memory)

Two more custom-gate shapes that read as `guards=none` to engine4 but are real gates: a **stored one-time token in
an option compared to `$_POST['nonce']`** (`get_option('wp_two_nonce_*') === $nonce`, deleted after use), and a
**public-but-rate-limited nopriv feature with an in-code `@security-fix CVE-xxxx` annotation** (wpdiscuz rating) —
both hardened. Also reinforced: `call_user_func` inside a `map_deep`/form-field-dispatch utility takes its callback
from plugin code/config, not the request.

## Lab hygiene

No plugin was installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 33: **5,699 findings · 341 confirmed · 6,591 false positives.** ~30 new plugins in the 10k–200k tier.
Another quiet popular-tier round — every real `nopriv`/upload/`call_user_func` surface the bias prioritized was
token-gated, config-callback, or a CVE-hardened by-design feature — no inflation.
