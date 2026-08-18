# 3-Round VDP Diagnosis — band 1,000–100,000 installs (2026-08-18)

Seeds 50051 / 50052 / 50053 · 60 picked (59 scanned; zipmoney deduped from R2) · engine1 deep-review
fan-out + manual reads · all 3 rounds coverage_reconcile **GATE PASS**.

## Confirmed (2)

### 1. zipmoney-payments-woocommerce ≤ 2.3.32 — Unauthenticated arbitrary WP option deletion  ★ VDP
- **R1**, ~2,000 installs, latest version. CWE-862. **CVSS 8.2** (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H).
- `parse_request` handler `process_zipmoney_actions` (class-wc-zipmoney-payment-gateway.php:63/320) has no
  auth/nonce/cap; `clear` route (:345-350) runs `delete_option(sanitize_text_field($_POST['checkout_id']))`
  → attacker controls the option name.
- **Dynamically confirmed**: unauth POST deleted a canary option (baseline bogus route left it intact).
- **Chain**: deleting `active_plugins` deactivated every plugin (all security plugins + WooCommerce) in one
  unauth request → site-wide availability loss. No privilege-escalation path (delete-only primitive).
- **Venue**: Wordfence (arbitrary-options-update, ≥25 installs) + WPScan; Patchstack via settings-change /
  significant-impact. CVE dd: no public advisory → probably_new (latest still vulnerable).
- Package: `poc/wp_zipmoney-payments-woocommerce_2.3.32_options-deletion/` (submit.md, poc.py, VERIFY.md).

### 2. farazsms ≤ 2.7.3 — Unauthenticated IDOR: WooCommerce customer PII disclosure  (WPScan)
- **R2**, ~1,000 installs, latest version. CWE-639/862. **CVSS 5.3** (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N).
- `[farazsms_order_review_landing_page]` template (farazsms-order-review-page.php:4-36) reads
  `intval($_GET['order_id'])` → `wc_get_order()` with no ownership/auth, prints billing full name + email.
- **Dynamically confirmed**: unauth GET `/order-review/?order_id=586` leaked `Victim Customer` /
  `victim-PII@example.com`; nonexistent id did not.
- **Chain**: order_id is sequential → 1..N walk harvests every customer's name+email. Read-only (phone/address
  not echoed; review submit forced to moderation-hold).
- **Preconditions**: farazsms WC-integration + woo_poll feature enabled + WooCommerce (a supported config).
- **Venue**: WPScan (Patchstack = order/PII IDOR → mVDP-only; Wordfence installs<50k). CVE dd: Patchstack's
  only farazsms entry is the reflected XSS ≤2.7.3 → this IDOR is not a known dup (probably_new).

## Notable but not headline
- **farazsms aff.php:432 reflected XSS** — real, but = the **already-published Patchstack reflected XSS**
  for farazsms ≤2.7.3 (2026-01-27). Known n-day, not claimed as new.
- **zipmoney capture/cancel + key-validation** (R1) — unauth payment-state manipulation / API-key oracle.
  Real, but payment business-logic → WPScan-only (Patchstack + Wordfence reject).
- **categorify sidebar.php:678 SQLi** (R3) — real, but admin-capability-gated → out of VDP scope.
- **pushalert sw.php** (R2) — `$_GET['elem']` reflected into a file served as application/javascript;
  no HTML sink, SW registration same-origin → not an exploitable XSS.
- **zettle StateMachineProvider** (R2) — unauth onboarding state machine, needs live Zettle OAuth; low value.

## Five-class coverage (all 60 plugins)
- **SSRF**: 0 eligible. All `wp_remote_*`/curl destinations were literal/host-locked (ippanel, zip, Amazon
  admin-set, GitHub vendor). H-7c HTTP_HOST hits were vendor libs (freemius/guzzle/tracy) or defensive.
- **SQLi**: 1 real but admin-gated (categorify); all unauth raw queries were single-quoted with WP magic
  quotes intact, or `$wpdb->prepare`, or constant strings.
- **XSS**: 1 known n-day (farazsms, published), 1 non-exploitable (pushalert). No new site-wide/unauth JS-exec.
- **RCE / POI**: 0. unserialize targets were vendor-github blobs or plugin-owned cache with no unauth write.
- **Upload**: 0. No unauth move_uploaded_file / handle_upload / sideload with attacker-controlled ext.
- **BAC**: B-type (unauth→sensitive sink) = the 2 confirmed. A-type (login-gated low-impact) demoted.

## Gate status
- R1: Targets 20 / Confirmed 1 / Manual-FP 32 / UNREAD 0 → PASS
- R2: Targets 19 / Confirmed 1 / Manual-FP 13 / UNREAD 0 → PASS
- R3: Targets 20 / Confirmed 0 / Manual-FP 64 / UNREAD 0 → PASS
