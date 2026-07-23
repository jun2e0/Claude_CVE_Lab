# Round 16 — 5k–50k random sample diagnosis (gated protocol)

- **Date:** 2026-07-23
- **Pool:** 2,223 in-band (5,000 ≤ installs ≤ 50,000), unscanned → `random.sample(30)`
- **Recon:** engine0/1b/4 via `bulk_scan.py --no-semgrep`
- **Gate:** `coverage_reconcile.py` → **PASS (UNREAD=0)** — every pipeline candidate closed or kept-reviewed.

## Outcome (first)

- **1 NEW reviewed finding (not yet dynamically confirmed):** `music-player-for-elementor` — authenticated (Author+) **blind path traversal** (CWE-22). Kept as an **open reviewed Candidate**, not FP.
- **31 pipeline candidates → false positive** (each read, rationale in KB `failed/`).
- **2 auto-FP solo hits** spot-checked (T3) → FP (themify upload_files-gated media browser; woo-payu `php://input` IPN read mis-flagged as LFI).
- No unauth RCE/SQLi/BAC.

## Tiering (all 30 assigned)

- **T1 (full read, 5):** simple-job-board (authz=5), woo-gift-cards-lite (authz=4), themify-popup, yith-woocommerce-brands-add-on, wp-paint
- **T2 (flow-slice, 6):** music-player-for-elementor, clickcease-click-fraud-protection, facebook-pagelike-widget, italy-cookie-choices, audit-trail, easy-pricing-tables
- **T3 (recon + spot-check, 19):** incl. woo-payu-payment-gateway, ai-provider-for-openai, wp-rss-retriever, wp-tiktok-feed, cdn-enabler, hyve-lite, embed-calendly-scheduling, th-all-in-one-woo-cart, …

## The reviewed finding — music-player-for-elementor (v2.5)

- **Entry:** `add_action('wp_ajax_mpfe_import_template', [$this,'import_mpfe_template'])` — authenticated, not nopriv.
- **Gates:** `check_ajax_referer('mpfe_import_nonce')` + `current_user_can('edit_posts')` + Elementor active.
- **Traversal:** `$filename = $_POST['filename']` (**unsanitized**, load-…:216) → `$filepath = MPFE_DIR_PATH.'templates/'.$filename` → `file_get_contents($filepath)` (:219). No `basename`/`realpath` guard → `filename=../../../../wp-config.php` reads arbitrary files.
- **Why LOW severity (honest):** the read content is **not reflected** — it is base64'd and handed to Elementor `templates_manager->import_template()`, which rejects non-template data and returns only a generic error (no file content). So the realizable impact is a **blind read / file-existence oracle** (distinct "Could not load the template file" vs Elementor parse error), plus possible import of a valid-JSON target as a viewable template. Authenticated Author+ + Elementor required.
- **Est.** CWE-22, CVSS ~4 (Medium-low, blind). **Status:** manually reviewed, kept open as Candidate; needs engine3 dynamic verification (lab needs Elementor + an Author user) before Confirmed.

## Why the 31 were FP (by class)

- **nopriv by design, hardened (simple-job-board):** public job-apply handler gated by nonce+referer; resume upload enforces an extension allowlist (`wp_check_filetype` rejects php) + rebuilt filename + index.php; `fetch_quick_job` returns only published jobs.
- **Developer-defined callback DI (yith-brands plugin-fw):** `call_user_func($field['yith-sanitize-callback'],$value)`, `save_postdata` gated by `current_user_can('edit_post')` — identical to round 15.
- **unserialize of own stored data (themify color swatches):** own `themify_saved_*` option; the one upload-unserialize uses `allowed_classes=false` (no object injection).
- **Upload tmp_name / fixed-stream reads (italy-cookie settings import, woo-payu `php://input`):** not attacker paths.
- **Admin/self-scoped or cosmetic writes (woo-gift-cards skip-popup, wp-paint review flags, *-dismiss-notice, license/onboarding nonce admin-rendered):** unauth-write smell at worst (skip_onboarding_popup) but nil impact / not low-priv reachable.
- **Literal ternary / internal-var output (audit-trail submenu, easy-pricing modal, themify export):** not request-reflected; admin context.
- **Log building not output (clickcease):** `$msg` built for `LogService::log`, never echoed.
- **Vendor SDK hardcoded host (facebook-pagelike buttonizer):** `wp_remote_post(vendor_api_base.$path)`, internal path.

## Cumulative (rounds 6–16, ~330 plugins this session)

Two real findings surfaced, both in the **missing-authorization / weak-input-validation** class that taint can't see and that the authz recon signal + manual review catch: round 15 `wp-scheduled-posts` (CONFIRMED authenticated BAC/IDOR) and round 16 `music-player-for-elementor` (reviewed authenticated blind path traversal). Consistent with the thesis: on WP.org's hardened popular plugins the real bugs are authenticated BAC/IDOR/traversal in specific under-guarded AJAX paths, not unauth RCE/SQLi, and not tied to any install band.
