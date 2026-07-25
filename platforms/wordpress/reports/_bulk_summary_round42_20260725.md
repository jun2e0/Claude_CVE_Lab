# Round 42 — expanded-category 1k–1M sample diagnosis (gated protocol)

- **Date:** 2026-07-25
- **Pool:** expanded high-risk categories, 1,000 ≤ installs ≤ 1,000,000, unscanned → 30 slugs
  (voting: epoll-wp-voting, totalpoll-lite; booking: timetics; invoices: sprout-invoices, wc-gateway-greeninvoice;
  chat: chat-help, better-chat-support, support-chat, olark-live-chat; GDPR/cookie: ninja-gdpr-compliance,
  seers-cookie-consent, cookie-notice-consent, uniconsent-cmp; reviews: social-testimonials, trustmary; …)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 62 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 62 manual FP

## Outcome (first)

- **0 new packageable findings.** High-value surfaces (GDPR data-access/erasure, booking IDOR, unauth voting, chat
  lead capture) were all correctly gated on manual review.
- **62 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The strong leads, and why they're clean

- **`ninja-gdpr-compliance`** (authz=26) — the big flag was the many AJAX handlers with no visible
  `current_user_can`, but every settings/request-processing handler is gated by
  `check_ajax_referer('njt_gdpr') + njt_gdpr_has_permission()` (= `current_user_can('manage_options')`, a class-8
  custom-cap wrapper engine4 doesn't recognize). The **`nopriv`** frontend handlers (`ajaxDataAccess`, `ajaxForgetMe`,
  `accept_policy/term`, `allow_cookie`) are nonce-gated and only **create a request CPT + email the admin** — they do
  **not** return or delete personal data; the admin processes requests via the `manage_options`-gated `RequestAction`.
  No unauth PII disclosure/erasure.
- **`timetics`** (appointment booking) — the booking REST is properly gated: `get_items` = `manage_timetics`,
  `delete/bulk_delete` = `edit_booking`, and `get_item`/`update`/`make_payment` require a **per-booking
  `appointment_token` (constant-time compare)** for guests. `create_item` and `get_entries`/`payment_methods` are
  public **by design** — `get_entries` returns only meeting **availability slots**, not customer PII. No IDOR.
- **`epoll-wp-voting`** — the addon/theme activate/**uninstall** handlers are `wp_ajax_` (auth) + nonce (admin addons
  page); the `nopriv` `it_epoll_opinion_multivote` is by-design public voting with `intval` poll_id, sanitized
  option, and `it_epoll_check_for_unique_voting` + fingerprint/session dedupe.
- **`chat-help`** — `handle_form_submission` is `chat_help_nonce`-gated and inserts the visitor's **own** sanitized
  lead (`sanitize_text_field`/`sanitize_url`/`esc_url_raw`) into `chat_help_leads`.
- **`social-testimonials`** — `echo $body_out` returns the JSON body of the plugin's **own hardcoded** `api.repuso.*`
  endpoint to a frontend `fetch` (JSON, not HTML; deliberately unescaped to stay valid JSON).
- **`pdf-for-elementor-forms`** — the `file_put_contents` are in the **vendored** dompdf/phpqrcode libraries; the
  `wp_remote_post` calls target the hardcoded Dropbox API; `pdf_reset_template` is admin.

## Note (patterns — all already in memory)

Reinforces: a custom-cap wrapper (`njt_gdpr_has_permission` → `manage_options`) reads as `guards=none` to engine4 but
is a real gate (class-8); GDPR/erasure "request" endpoints that only **queue a request + notify admin** are safe
(the double-step flow), not unauth data access; **per-record token + `hash_equals`** guest access (timetics
`appointment_token`) is not IDOR; a REST endpoint that returns only **availability** (not PII) is fine to be public;
by-design public voting with dedupe is not a finding; vendored PDF/QR libs and trusted-hardcoded-API JSON proxies are
noise. No new pattern.

## Lab hygiene

No plugin installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 42: **5,703 findings · 343 confirmed · 8,069 false positives** (crossed 8k FP). The expanded-category
pool continues to yield fresh, diverse targets, but this batch was uniformly well-gated. The session's confirmed win
remains **blocks-for-shopengine 2.4.3 Contributor stored XSS** (R38, verified + packaged).
