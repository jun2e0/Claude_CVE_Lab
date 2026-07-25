# Round 39 — 1k–1M sample diagnosis (gated protocol)

- **Date:** 2026-07-25
- **Pool:** `pick_targets.py` high-risk categories, 1,000 ≤ installs ≤ 1,000,000, unscanned → 30 slugs
  (easy-post-submission, simple-membership-wp-user-import, debug-log-config-tool, wc-vendors, magnify-suggestive-search,
  sms-alert, geo-my-wp, mapster-wp-maps, propertyhive, custom-iframe, product-blocks, advanced-forms, nelio-content, …)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 161 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 161 manual FP

## Outcome (first)

- **0 new packageable findings.** Every candidate resolved to false-positive / by-design / nil-impact on manual review.
- One **genuine but below-bar** item honestly recorded: `mapster-wp-maps` bundles the upstream "ACF Photo Gallery
  Field" library whose `acf_photo_gallery_edit_save`/`remove_photo` (authenticated, nonce-gated) update an
  attacker-chosen `$attachment` with no per-object capability check — a real authenticated attachment
  title/caption/meta **IDOR**, but narrow (needs an editable `acf_photo_gallery` field) + moderate impact + it's
  vendored third-party code (belongs upstream). Not packaged.
- **161 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The strong leads, and why they're clean

- **`easy-post-submission`** (my top hypothesis — guest post submission) — `create_post` is `wp_ajax_nopriv_` but
  well hardened: content is `wp_kses_post`'d, `post_status`/`post_author` come from admin **form settings**,
  `post_type` is hardcoded `'post'`, editing an existing post requires `is_user_logged_in()` +
  `current_user_can('edit_post')`, and custom fields are stored as a fixed `{content,label,type}` array with
  `sanitize_key` key + `sanitize_text_field` values. The nonce is a public-form CSRF token by design.
- **`magnify-suggestive-search`** — the `nopriv` autocomplete's `posts_where` filter uses
  `$wpdb->prepare(' AND post_title LIKE %s', esc_like($title_like))` and `wp_send_json`s title/permalink — prepared,
  no XSS.
- **`geo-my-wp`** — both `get_row`s are `$wpdb->prepare(... WHERE ID=%d)`; the `maybe_unserialize` source is the
  `gmw_forms.data` admin form-editor config (not attacker-writable).
- **`propertyhive`** (84 candidates) — admin report `echo ' selected/checked'`, `dry_run` admin email-preview debug
  echoes, and frontend member-portal handlers each `check_ajax_referer`'d and scoped to `get_current_user_id()`
  (`ph_userdetails` updates only the current user — no IDOR); admin note actions require
  `current_user_can('manage_propertyhive')`; the `wp_remote_post` is a hardcoded Cloudflare Turnstile URL (not SSRF).
- **`sms-alert`** — `saveShareCartData` (`nopriv`) is a by-design public share-cart (nonce + phone validation +
  sanitized, writes the visitor's own cart); the `echo $_SERVER['HTTP_REFERER']` is an admin-template
  reflected-Referer (browser-encoded, admin-only) = low-value.
- **`debug-log-config-tool`** / **`simple-membership-wp-user-import`** (hypotheses: log disclosure / privesc) — both
  admin-gated (`verify()` + admin page; admin CSV import) with no `nopriv` surface.

## Note (patterns — all already in memory)

Reinforces: a well-designed `wp_ajax_nopriv_` **guest-submission** form (form-settings-controlled status/author,
hardcoded post_type, `wp_kses_post` content) is FP; prepared `LIKE %s` autocomplete is FP; `maybe_unserialize` from an
**admin form-config** column is FP; `get_current_user_id()`-scoped account update is not IDOR; reflected
`$_SERVER['HTTP_REFERER']` in an admin template is low-value (browser-encoded); vendored SDK `php://input` reads
(PayPal) and vendored ACF l10n arrays are noise. The one **authenticated attachment IDOR** (vendored ACF Photo
Gallery Field) is real but narrow/moderate/upstream — recorded, not inflated.

## Lab hygiene

No plugin installed to the live target this round (static review only). Baseline unchanged (lab was restored from the
`pre_blocks_shopengine_r38` snapshot after the R38 XSS dynamic confirmation).

## Cumulative

KB after round 39: **5,703 findings · 343 confirmed · 7,631 false positives.** A busy 1k–1M round (161 candidates)
but every real `nopriv`/upload/SQL/account surface was hardened, prepared, current-user-scoped, or admin-gated. The
session's confirmed win remains **blocks-for-shopengine 2.4.3 Contributor stored XSS** (R38, dynamically verified +
packaged). Continue the 1k–5k / small-plugin bias for yield.
