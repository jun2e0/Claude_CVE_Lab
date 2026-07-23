# Round 17 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-23
- **Pool:** 2,193 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep`
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**

## Outcome (first)

- **0 new findings.** All **38 pipeline candidates → false positive** (each read, rationale in KB `failed/`), plus 2 auto-FP solo hits spot-checked (T3) → FP.
- Heavy authz signal (decorator authz=7, yith/wholesale authz=4 each) resolved entirely to **nonce-gated admin actions, notice/promo dismissals, and public-by-design handlers** — none low-priv reachable.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** decorator-woocommerce-email-customizer (authz=7), yith-woocommerce-ajax-search (authz=4), woocommerce-wholesale-prices (authz=4), inpost-for-woocommerce, anwp-post-grid-for-elementor
- **T2 (flow-slice, 5):** flexible-invoices, child-theme-wizard, slider-wd, enhanced-tooltipglossary, phoenix-media-rename
- **T3 (recon + spot-check, 20):** incl. woo-poly-integration, login-security-recaptcha, wp-ban, boxzilla, g-business-reviews-rating, enable-virtual-card-upload-vcardvcf, …

## Why all 38 were FP (by class)

- **Notice/promo/review dismissals (wholesale-prices ×4, decorator bfcm, flexible-invoices, yith onboarding):** nonce-gated `update_option`/user-meta cosmetic flags; negligible impact.
- **Nonce gated to an admin screen (inpost product-table, decorator email-customizer + test-email, yith start/update_index):** the nonce is localized only on the plugin's own admin page (view_woocommerce_reports / manage_woocommerce / customize), so not low-priv reachable; test-email also gates on `is_admin()`. **Contrast round 15** — there the nonce leaked to any edit_posts user via the Elementor footer; here the enqueue is screen-checked.
- **Log writing, not output (inpost webhook ×6):** `wc_get_logger()->debug(print_r($body))` → WC log files (esc_html'd in the viewer). Not XSS.
- **nopriv by design (yith legacy ajax product search):** anonymous shopper search returning published products.
- **Scanner misclassification (anwp ×4):** `get_terms/get_posts/get_users(['include'=>ids])` flagged as LFI — they are DB queries, not file ops.
- **Per-attachment authz (phoenix-media-rename):** `current_user_can('edit_post', $attachment_id)` + nonce.
- **sanitize_file_name / cap-gated file ops (child-theme-wizard, slider-wd):** child-theme dir uses `sanitize_file_name` (no traversal) + `check_admin_referer`; slider-wd blueimp UploadHandler open-redirect/header-injection is gated by `current_user_can('unfiltered_html')` (Editor+) with PHP CRLF protection.
- **Own-option / literal output (enhanced-tooltip redirect + sysinfo download, decorator storefrog, slider AdminView, phoenix):** developer-config option redirect; `wp_strip_all_tags` + `text/plain` attachment; literal ternaries.
- **Vendor hardcoded-host SSRF (slider-wd api.php):** `wp_remote_get('https://api.web-dorado.com/...')`.

## Cumulative (rounds 6–17, ~360 plugins this session)

Two real findings total across the sweep: round 15 `wp-scheduled-posts` (CONFIRMED authenticated BAC/IDOR) and round 16 `music-player-for-elementor` (reviewed authenticated blind path traversal, escalation-capped by Elementor's own importer validation). Round 17 = 0. The signal holds: on WP.org's hardened popular plugins, real bugs are authenticated missing-authorization/traversal in specific under-guarded AJAX paths — the recurring FP that dominates this class is **nonce-gated admin actions** where the nonce is properly screen/cap-scoped (the exact discriminator that separated the round-15 finding from its 66 same-round FPs).
