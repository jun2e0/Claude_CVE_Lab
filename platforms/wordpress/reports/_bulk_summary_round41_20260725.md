# Round 41 — expanded-category 1k–1M sample diagnosis (gated protocol)

- **Date:** 2026-07-25
- **Pool:** the original 26 high-risk categories were exhausted at 10k–1M, so `pick_targets` was **expanded with 24
  new vuln-rich categories** (LMS, booking, events, forum, gallery, job board, directory, real estate, donation,
  backup, file manager, popup, social login, newsletter, poll, review, chat, invoice, table, slider, landing page,
  cookie consent, maintenance, CPT, form builder) → a fresh pool of **30 slugs**: events-made-easy, dsidxpress,
  houzez-property-feed, email-subscribe, ulisting, simple-event-planner, jobboardwp, jobwp, wptelegram-login,
  wp-fundraising-donation, wp-event-aggregator, new-photo-gallery, … (real estate / events / galleries / job boards)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 113 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 113 manual FP

## Outcome (first)

- **0 new packageable findings.** The expanded categories surfaced genuinely scary-looking primitives — a PHP
  `eval()`, an unauthenticated import handler, a social-login auth path, several `nopriv` handlers and file uploads —
  **every one of which was correctly constrained** on manual review.
- **113 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The scary-looking leads, and why they're clean

- **`houzez-property-feed`** (PHP `eval()` + `nopriv` import + double `maybe_unserialize`) —
  - The `eval($eval)` (`array-functions.php:18`) is the php.net `array_multisort` helper; its **only** caller passes a
    **hardcoded** `array('label' => SORT_ASC)` (`import-functions.php:377`) — no request data reaches `$eval`, so no
    eval injection.
  - `import_properties_batch` (`wp_ajax_nopriv_`) only processes the admin-populated
    `houzez_property_feed_property_queue` table (prepared `SELECT … status='pending'`) — it reads **no request
    data**; it is the plugin's background-loopback batch processor (unauth only so the fork works). Trigger-only.
  - `fetch_xml_nodes` is `wp_ajax_` (auth) + `wp_verify_nonce('hpf_ajax_nonce')` admin feed-fetch SSRF; the double
    `maybe_unserialize` runs on an **admin-configured** feed.
- **`wptelegram-login`** (auth path) — `LoginHandler` verifies the Telegram login with the **standard HMAC-SHA256**
  (`data_check_string` + bot-token-derived secret) via `hash_equals`, plus an `auth_date ≤ DAY_IN_SECONDS` replay
  check, before `wp_set_auth_cookie`. Forgery needs the bot-token secret. No bypass.
- **`events-made-easy`** (surface 87.5; SQLi CVE history) — the 24 `get_row/get_results` all use a `$prepared_sql`
  built by `$wpdb->prepare(… %d/%s …)`; the RSVP/CSV `move_uploaded_file` uses `wp_check_filetype_and_ext`
  (WP allowed mimes → no PHP).
- **`jobwp` / `jobboardwp`** (frontend upload) — `jobwp` enforces a `.pdf` extension allowlist + `sanitize_file_name`;
  `jobboardwp` validates the logo as an image type + `wp_unique_filename`. No arbitrary upload.
- **`simple-event-planner`** — the unescaped admin-column `echo` of `event_address` is not injectable because
  `event_address` is stored via `sanitize_text_field` on save (no `<>`); `sep_event_option_save` (`nopriv`) is
  `check_ajax_referer`'d and writes the plugin's own options through `array_map('sanitize_text_field', …)`.
- **`ulisting`** — `generation_css` writes only `.css`, and every caller passing request data is
  `current_user_can('manage_options')` + nonce (admin CSS builder).
- **`email-subscribe`** — `store_email` (`nopriv`) is nonce-gated + `sanitize_email`/`is_email` + `$wpdb->prepare`.
- **`dsidxpress`** — the `eval(a.responseText)` are **client-side JavaScript** emitted into the IDX widget (browser
  eval of the dsidx API response), not PHP; the `nopriv` handlers proxy to the dsSearchAgent IDX service by design.

## Note (patterns — all already in memory, plus one reinforced)

Reinforced: a PHP `eval()` is only a finding if **request data reaches the eval string** — trace the caller (here
hardcoded); a `wp_ajax_nopriv_` handler that only drains an **admin-populated DB queue** with no request input is a
trigger-only background loopback, not an injection sink; standard **Telegram/OAuth HMAC + `hash_equals` + replay
window** is secure; `sanitize_text_field` on **save** neuters an unescaped **display** echo (no `<>`);
`wp_check_filetype_and_ext` / extension-allowlist uploads are not arbitrary upload; **client-side** `eval` in emitted
JS is not server RCE. No new pattern needed.

## Toolkit change

`scripts/pick_targets.py` — added 24 new category search terms (committed) so the diagnosis pipeline has a fresh
unscanned pool after the original 26 categories ran dry at 10k–1M.

## Lab hygiene

No plugin installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 41: **5,703 findings · 343 confirmed · 7,941 false positives.** The category expansion worked — a large
fresh pool (real estate, events, galleries, job boards, newsletters) — but this batch was uniformly well-constrained.
The session's confirmed win remains **blocks-for-shopengine 2.4.3 Contributor stored XSS** (R38, verified + packaged).
