# Round 30 — 5k–50k sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** `pick_targets.py` high-risk categories, 5,000 ≤ installs ≤ 50,000, unscanned → 30 slugs
  (form / membership-login / import-export / RSS / file-tool set: simple-membership, form-maker,
  calculated-fields-form, wp-import-export-lite, wp-rss-aggregator, profile-builder, wpide, secupress, …)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 167 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 167 manual FP

## Outcome (first)

- **0 new packageable findings.** Every candidate resolved to false-positive or nil-impact on manual review.
- The unauth/high-impact recon bias again surfaced the right code (an unauth REST proxy, a `test_type=false`
  upload, a membership deserialize cluster, a 27-handler authz cluster) — each turned out hardened, compensated,
  or non-attacker-controlled.
- **167 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The strong leads, and why they're clean

- **`compressx`** (27 authz, all guards=none) — every handler starts with
  `$compressx->ajax_check_security('compressx-can-use-*')` = `check_ajax_referer('compressx_ajax')` +
  `current_user_can('manage_options')`. engine4 missed the wrapper (dominant **class-8** FP). Admin-only.
- **`simple-membership`** (surface 132, dataflow=50) — the "LFI" is `get_current_page_url()` URL construction (not
  a file include; taint mis-attribution); the `extra_info` `maybe_unserialize` reads **plugin-serialized structured
  arrays** (`update_account_extra_info` does `serialize($array)` of internal txn/subscription data), not
  attacker-injectable raw serialized objects; `fwrite`/`print_r` target the fixed plugin log file.
- **`woocommerce-google-adwords…`** — the `__return_true` `gtg-proxy` REST route is an **SSRF-hardened** Google
  server-side-tagging proxy: `build_fps_url` yields `https://<tag_id>.fps.goog/…` and `is_valid_fps_url()` enforces
  a `wp_parse_url` **host-suffix** check (`.fps.goog`) + HTTPS — host-based, so `$tag_id` tricks can't redirect off
  Google. `call_user_func([self, $method])` dispatches an allowlisted `$validators` map.
- **`profile-builder`** — the registration simple-upload `wp_handle_upload(test_form=false)` still enforces WP
  mime/ext (blocks `.php`); the `echo $admin_fields` is admin back-end custom-field render.
- **`wp-import-export-lite`** — `wpie_tempalte_import` is gated by `\wpie\Security::verify_request` (custom
  nonce+cap, class-8) **and** an explicit `wp_check_filetype($filename) === 'text/plain'` `.txt`-only check that
  compensates the `wp_handle_upload( … 'test_type' => false )` — so the disabled WP mime check does **not** yield an
  arbitrary/`.php` upload.
- **T2**: `wp-rss-aggregator` admin-help "include/require" hits are the query-param **names**
  `$_GET['support-include-log']` (naming mis-flag, not PHP `include()`); `woo-bulk-editor woobe_manage_alert` is a
  review-nag timer (nil); `secupress` XSS is admin settings-module rendering; `contact-form-plugin` BWS-framework
  feedback AJAX (nonce).

## Two FP recognitions worth noting (added to memory)

- **`wp_handle_upload( … 'test_type' => false )` looks like arbitrary upload** — it disables WP's own mime/ext
  gate — **but check for a COMPENSATING explicit filetype check nearby**. `wp-import-export-lite` gates the very
  next lines on `wp_check_filetype($name) === 'text/plain'` (`.txt` only), so the disabled check is moot. Read the
  surrounding validation before treating `test_type=false` as an arbitrary-upload finding.
- **`__return_true` REST proxy with a host-suffix validator is not SSRF** — an unauth proxy that builds an upstream
  URL and validates it via `wp_parse_url()` host-suffix (`substr($host,-9) === '.fps.goog'`) + scheme is properly
  SSRF-guarded; `$param` tricks can't move the parsed host off the trusted domain. engine4's guards=none on the
  `__return_true` route is a FP when such a validator is present — read `is_valid_*_url()` before flagging.

## Lab hygiene

No plugin was installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 30: **5,699 findings · 341 confirmed · 6,005 false positives.** ~30 new plugins scanned. A quiet
round: every real unauth/upload/deserialize surface the bias pulled into T1/T2 was hardened (SSRF host-suffix
validation, `.txt`-only upload, custom security wrappers), mis-flagged (URL construction, `include` param names),
or non-attacker-controlled (plugin-serialized deserialize) — no inflation.
