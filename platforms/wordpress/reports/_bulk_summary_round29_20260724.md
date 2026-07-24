# Round 29 — 5k–50k sample diagnosis (gated protocol)

- **Date:** 2026-07-24
- **Pool:** `pick_targets.py` high-risk categories, 5,000 ≤ installs ≤ 50,000, unscanned → 30 slugs
  (CRM / security-plugin / role-editor / guestbook / WooCommerce-heavy set: zero-bs-crm, gwolle-gb,
  woocommerce-jetpack, security-malware-firewall, wp-simple-firewall, xo-security, wpfront-user-role-editor, …)
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 109 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**; 109 manual FP

## Outcome (first)

- **0 new packageable findings.** Every candidate resolved to false-positive or nil-impact on manual review.
- The unauth/high-impact recon bias surfaced the right code to read (several genuinely `nopriv` handlers,
  `move_uploaded_file`, deserialize clusters) — each turned out to be properly guarded or non-attacker-controlled.
- **109 candidates → manual false positive**, each with a written per-plugin reason in the KB.

## The strong leads, and why they're clean

- **`zero-bs-crm` (Jetpack CRM)** — the 12-handler authz cluster all gate on **custom CRM permission functions**
  (`zeroBSCRM_permsInvoices/permsCustomers()`, `zeroBSCRM_isZBSAdminOrAdmin()` → `has_cap('admin_zerobs_*')`),
  which engine4's `CAP_RE` doesn't recognize (recurring class-8 FP). The `move_uploaded_file` profile-picture upload
  enforces `jpcrm_file_check_mime_extension` (image ext+mime) and writes `avatar_<rand>.<mapped-ext>` into a secured
  dir. XSS candidates are all `esc_attr`'d metabox fields; `api/*.php` reads are `php://input`. (One nit:
  `zbs_invoice_mark_paid` lacks a nonce → admin-victim CSRF, low.)
- **`gwolle-gb` (guestbook)** — all 10 `maybe_unserialize` read **plugin OPTIONS**
  (`get_option('gwolle_gb_addon-*')`) = admin-set config, not guest-submittable. Guestbook submissions store entries
  in a table, never these options → no untrusted deserialization.
- **`search-replace-wpcode`** — `wsrw_connect_process` (`nopriv`) is the WPForms-style connect callback gated by
  `hash_hmac('sha512', get_option('wsrw_connect_token'), wp_salt()) === $_REQUEST['oth']` — requires the site secret
  `wp_salt()` + the admin-generated token. engine4 flagged guards=none because it can't model the HMAC gate.
- **`woocommerce-jetpack` (Booster)** — the frontend checkout `move_uploaded_file` runs
  `wp_check_filetype_and_ext` + `is_extension_blocked` and writes to a `tempnam()` random destination (no
  user-controlled filename/extension).
- **`wp-social-reviews`** — `savePhotos` (`nopriv`) is **recently hardened**: a developer comment acknowledges the
  logged-out-nonce issue and adds an `isPublicRenderableTemplate($id)` gate; only public feed templates are
  processed, images sourced from public platform feed config.
- **`advanced-dynamic-pricing` / `pw-bulk-edit` / `security-malware-firewall`** — admin CSV import (`file()` on the
  admin's own upload, nonce-gated); `maybe_unserialize` of an admin option (`pwbe_views`); malware-scanner
  `file_get_contents` restricted to files present in the FSWatcher journal.

## Two FP recognitions worth noting (added to memory)

- **HMAC-gated `nopriv` "connect" callback**: the WPForms/WPCode-family auto-upgrade flow registers a `nopriv`
  handler but gates it on `hash_hmac(sha512, stored_token, wp_salt()) === $_REQUEST['oth']`. engine4 reports
  guards=none (no cap/nonce), but the HMAC-with-`wp_salt()` is a strong secret gate — not unauth-forgeable. Read the
  `process()` body before treating a `_connect_process` nopriv as a finding.
- **Second-order deserialize whose source is `get_option`/admin config, not user input**: a `maybe_unserialize`
  flagged "stored->read" is only object-injection if the stored value is attacker-writable. When the source is a
  plugin OPTION set via the admin settings screen (gwolle-gb, pw-bulk-edit), it is admin-controlled → FP. Trace the
  store side before assuming untrusted deserialization.

## Lab hygiene

No plugin was installed to the live target this round (static review only). Baseline unchanged.

## Cumulative

KB after round 29: **5,699 findings · 341 confirmed · 5,747 false positives.** ~30 new plugins scanned. A fully
quiet round: the unauth/high-impact bias pulled every real `nopriv`/upload/deserialize surface into T1/T2, and
manual review confirmed each was hardened (HMAC gate, mime+ext+tempnam, isPublicRenderableTemplate), admin-gated
(custom CRM caps, CSV import), or non-attacker-controlled (option-source deserialize) — no inflation.
