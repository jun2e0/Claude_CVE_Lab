# Round 8 — Diagnosis Summary (30 plugins, ~400k–600k installs)

- Date: 2026-07-22
- Cohort: fresh popular slugs (5000+ filter; landed in the 400k–600k tier), not previously scanned
- Pipeline: engine0 recon + engine1b dataflow + engine4 authz (no semgrep) → **engine1 = Claude manual review** (T1 full / T2 flow-slice / T3 spot-check)

## Outcome
**0 exploitable findings.** All 30 resolved to FP / well-defended. (3rd consecutive clean round in the 400k–1M tier.)

| Tier | Plugins | Result |
|---|---|---|
| T1 (full) | ocean-extra(47), pagelayer(44), wp-maintenance-mode(26), siteorigin-panels(17), pixelyoursite(17) | all FP |
| T2 (flow-slice) | yith-woocommerce-wishlist, kirki, extendify, speedycache, woocommerce-services, facebook-for-woocommerce, easy-wp-smtp, gosmtp, siteguard, ninja-forms | all FP |
| T3 (spot-check) | broken-link-checker, wp-statistics, mailpoet, sureforms, backwpup, taxonomy-terms-order, woo-checkout-field-editor-pro, meta-box, redis-cache, pojo-accessibility, ml-slider, siteseo, disable-gutenberg, wp-pagenavi, webp-converter-for-media | all FP |

## Notable defenses (why high-surface candidates were FP)
- **ocean-extra** (surface 47) — demo importers all `manage_options`+nonce; `unserialize([...'allowed_classes'=>false])`; "RCE" is a `wp_kses_data` sanitizer-DI callback.
- **pagelayer** (surface 44) — export path-traversal is `edit_theme_options`(admin); media replace is `upload_files`+`edit_post` ownership + `wp_check_filetype_and_ext` MIME; non-admin XSS filtered.
- **wp-maintenance-mode** — the two `nopriv` handlers are the only unauth surface and both hold: `add_subscriber` = `sanitize_email`+`is_email`; `send_contact` = fixed admin recipient + `sanitize_email`'d Reply-To (no CRLF).
- **backwpup** — 26 REST routes all `current_user_can('backwpup'/JOBS_START/BACKUPS_DELETE)` + arg validate/sanitize.
- **sureforms** — 3 `__return_true` public REST routes are internally nonce-gated (submission-specific `srfm_after_submission_<id>`) or benign (geo-IP, public form markup).
- **kirki / pixelyoursite** — `maybe_unserialize` on the plugin's own post-meta / on the EDD update-server response (MITM-only). Not attacker bytes.
- **yith / ocean-extra** — `call_user_func($field['*-sanitize-callback'])` DI, callbacks from developer field definitions.
- **taxonomy-terms-order** — same author/pattern as post-types-order; default `capability=manage_options` (the `level_N` self-level branch is legacy, non-default).

## Trend (rounds 6–8, 400k–1M tier, 90 plugins)
- Round 6 (1M): 1 low, conditional (autoptimize open-redirect, neutralized by core redirect_canonical).
- Round 7 (600–800k): 1 sink-confirmed but **dead-code / unreachable** (coming-soon).
- Round 8 (400–600k): **0**.
The extra raw attack surface at mid-tier (round 8 top surface 47 vs round 6's 34) is consumed by custom-cap wrappers, submission-specific nonces, `allowed_classes=>false`, MIME-checked uploads, and DI sanitizer callbacks. Real exploitable bugs remain absent through 400k+ installs.
