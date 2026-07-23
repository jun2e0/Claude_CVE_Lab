# Round 20 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-23
- **Pool:** 2,103 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep` — 58 candidates
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)**

## Outcome (first)

- **2 NEW reviewed findings (not yet dynamically confirmed), both in `webpushr-web-push-notifications` v4.39.0, kept open as Candidates:**
  1. **Contributor+ → Admin stored XSS** (CWE-79) via the post notification metabox (title/body).
  2. **Missing Authorization** (CWE-862) on `wp_ajax_webpushr_test_notification` — no nonce/cap; triggers a push-notification send + arbitrary post_meta write.
- **55 pipeline candidates → false positive** + T3 auto-FP solo hits spot-checked → FP.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** branda-white-labeling (surface 41), shortcode-ui, webpushr-web-push-notifications, oopspam-anti-spam, mystickyelements
- **T2 (flow-slice, 7):** hivepress, xml-sitemap-generator-for-google, ultimate-posts-widget, wb-custom-product-tabs-for-woocommerce, ghostkit, gravity-forms-pdf-extended, wpc-composite-products
- **T3 (recon + spot-check, 18):** incl. ithemes-sync, branda, leadinfo, bv-cloudways-automated-migration, oopspam, …

## Finding 1 — webpushr stored XSS (Contributor+ → Admin)

- **Save (no guard):** `save_send_notification_flag()` on `save_post` (`include/webpushr_functions.php:698-702`) does `update_post_meta($post_id, 'webpushr_notification_title'|'webpushr_notification_body', $_POST[...])` **raw — no `check_ajax_referer`, no `current_user_can`, no sanitization.**
- **Render (unescaped):** the metabox `wpp_notification_box` echoes `value='". $webpushr_notification_title ."'` (`:513`, single-quote attribute breakout) and `<textarea>". $webpushr_notification_body ."</textarea>` (`:517`).
- **Impact:** a Contributor sets a malicious title/body on their own draft; when an admin/editor opens that post's edit screen the payload executes in the admin's session. `edit_posts` → admin privilege boundary. CVSS ~6.4.

## Finding 2 — webpushr missing-authorization push send

- **Handler:** `wp_ajax_webpushr_test_notification` → `webpushr_test_notification()` (`include/webpushr_functions.php:436`), authenticated (not nopriv), **no nonce, no capability check.**
- Does `update_post_meta($_POST['post_id'], 'webpushr_notification_preview', 1)` on an attacker-chosen post and calls `post_published_notification('publish','draft', get_post($_POST['post_id']), true)` — which passes its own `new_status=='publish'` guard and proceeds to trigger a web-push send.
- **Impact:** any logged-in user (subscriber+) can write the preview meta on arbitrary posts and trigger a push-notification send (also CSRF-able). Exact recipient scope (all subscribers vs a preview/test device) needs dynamic confirmation. CWE-862.

## Why the 55 were FP (representative)

- **Public form, escaped on display (mystickyelements):** nopriv contact form is nonce-gated, mails the admin-configured recipient, stores via `$wpdb->insert` (parameterized), and renders every lead field with `esc_attr()`.
- **Developer-defined callback DI (branda ×3 rce, hivepress router/listing):** `call_user_func($registered_callback, …)` with `is_callable`; not user input.
- **Scanner misclassification (shortcode-ui ×11):** `get_terms/get_users/get_posts(['include'=>absint-list])` flagged as LFI.
- **Nonce+cap gated admin actions (branda `check_input_data`, oopspam `manage_options`, gravity fonts, ghostkit customizer-permission template loader):** admin/editor only.
- **Literal / condition / config output (webpushr public key & checked-flags & API segment names, oopspam wizard flags, wpc `selected()`, gravity `isset($_GET['print'])`):** not request reflection.
- **Upload tmp_name / fixed-path reads (xml-sitemap import, branda file include):** not attacker paths.
- **Notice/feedback dismissals (ultimate-posts-widget, wb-custom-product-tabs):** trivial self-actions.

## Cumulative (rounds 6–20, ~450 plugins this session)

Findings: **2 CONFIRMED** (wp-scheduled-posts BAC/IDOR, wp-linkedin missing-auth+CSRF), **4 reviewed-open** (music-player blind traversal; webpushr stored-XSS + missing-auth push). 1 retracted by dynamic verification (related-posts). The invariant holds: real bugs are authenticated missing-authorization / unescaped-stored-input in specific under-guarded AJAX/metabox/save_post paths; the dominant FP is nonce/cap-gated admin actions.
