# VDP Round — band 1,000–30,000 · seed 9776396 · 2026-08-31

**Mode:** VDP (`pick_targets --count 10 --vdp --auto`, 3-year freshness filter; all 10 fanned out to subagents for manual source read-through). Backstops fully on (engine 0/1b/2/4/7/8; semgrep + axes not skipped).
**Selection:** band 1k–30k, seed 9776396, `--band-scan` (popular sort, early stop after 3 pages below 1000). Freshness [VDP]: dropped 523 stale (last_updated < 2023-08-31) + 0 unknown-age. Directory cache: `popular_60_pp250_band1000.json` (8000 plugins in 32 API calls). Pool ample — no top-up.

## Round Summary (machine-generated — coverage_reconcile.py)

```
Targets 10 / T1(full-read) — / T2(slice) — / candidates 16 / Confirmed 2 / Manual-FP 14 / UNREAD 0
진입점 스윕(§H-7c): 완주 10/10, 진입점 10, NO-GUARD 2, nopriv+논스만 1, 미가드∩민감객체 0
engine7 축(§H): nonce 3/3, poi 9/9, xss 1/1
GATE: PASS (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=10/10)
```
> VDP mode reads all 10 targets via subagent fan-out rather than the T1/T2 surface buckets; the T1/T2 columns are N/A this round (every target was read).

## Targets (10)

| # | slug | ver | installs | updated | verdict |
|---|---|---|---|---|---|
| 1 | subscription | 1.11.2 | 1,000 | 2026-08-30 | 2 real-but-unreportable defects (documented below) |
| 2 | adv-geoip-redirect | 2.1.4 | 1,000 | 2026-05-22 | clean (3 axis candidates → FP) |
| 3 | woo-exchange-rate | 17.5.0 | 1,000 | 2025-07-14 | 1 source-confirmed CSRF (documented, not packaged) |
| 4 | wpupper-share-buttons | 3.52 | 4,000 | 2025-03-27 | **CONFIRMED · unauth report disclosure** |
| 5 | export-plugins-and-templates | 1.3 | 1,000 | 2024-08-09 | **CONFIRMED · CSRF path-traversal file read** |
| 6 | external-permalinks-redux | 1.3.2 | 2,000 | 2026-01-16 | clean |
| 7 | fluent-forms-connector-for-mailpoet | 1.0.7 | 1,000 | 2026-05-23 | clean (delegates to FluentForm core) |
| 8 | gf-edit-entries | 0.1.6 | 2,000 | 2025-02-11 | clean (53 LOC; links to GF's own gated screen) |
| 9 | surbma-yoast-seo-sitemap-to-robotstxt | 2.1 | 2,000 | 2026-03-27 | clean (37 LOC robots.txt filter) |
| 10 | remove-w3c-validation-type-warnings | 1.0 | 1,000 | 2026-06-02 | clean (37 LOC output-buffer str_replace) |

## Confirmed (2) — dynamically verified (engine 3)

### C1 · wpupper-share-buttons 3.52 — Unauthenticated sharing-report CSV export (CWE-862 → CWE-200)
- **Root cause:** `Controller/share-reports.controller.php:367` `export_csv()` hooked to `admin_init` (`:81`), guarded only by `is_sharing_report_page()` (GET `page`) + `export=true`; no `current_user_can`, no nonce. The `manage_options` capability is enforced only on the menu render (`:117`).
- **Reachability (key):** `admin_init` fires for **unauthenticated** requests on `/wp-admin/admin-post.php` and `/wp-admin/admin-ajax.php` (WP7 needs a dummy `action`), which do **not** run `admin.php`'s per-page capability routing. So export_csv runs for anyone. `admin.php?page=…` correctly 302s for anon (the plugin's own gap is masked only on that one entry file).
- **Dynamic proof:** anon (no cookies) `GET /wp-admin/admin-post.php?page=wpusb-sharing-report&export=true` → HTTP 200 `text/csv` leaking a seeded **private** post title + share stats. Probe mu-plugin confirmed `admin_init … user=0 login=N export_hook=YES`.
- **Escalation (§I):** attempted unauth SQLi via the same path — `orderby`/`order` whitelisted (`_get_sql_orderby`/`_get_sql_order`), `search` esc_sql+esc_like in a quoted LIKE, dates via `convert_date_for_sql`. **Did not escalate.** Ceiling = unauth disclosure of report data (titles of non-public posts + share counts + dates). CVSS 5.3.
- **CVE due-diligence (§F-3):** `probably_new`. WPScan lists 3 wpupper vulns, all fixed by ≤3.52; the CWE-862 conflict **CVE-2024-4997** is a *different* function (front-end share-link disclosure of password-protected content, fixed 3.50). This is the report export, still live in 3.52. Pre-submission: human to confirm Patchstack/Wordfence per-plugin pages.
- **Venue:** WPScan (Patchstack conditional — needs sensitive-object/High impact, not met; all-Low 5.3 hits the severity floor. Wordfence OUT <50k).
- **PoC:** `poc/wp_wpupper-share-buttons_3.52_unauth-sharing-report-disclosure/` (check_poc.py clean; poc.py reproduces VULNERABLE).

### C2 · export-plugins-and-templates 1.3 — CSRF + path traversal → arbitrary file disclosure (CWE-22 + CWE-352)
- **Root cause:** `export-plugins-templates.php:106-124` / `:85-103` — `$_POST['plugins']` / `$_POST['themes']` used unsanitized in both the `rscandir()` scan path (`wp-content/plugins/<val>/`) and the PclZip output path; entry points `includes/export-plugin-page.php:21` / `export-template-page.php:21` carry no nonce and verify none.
- **Reachability:** direct request is `manage_options`-gated (admin menu), so the **missing nonce (CSRF)** is the enabler — an unauth attacker lures a logged-in admin. `../` is unaffected by magic quotes.
- **Dynamic proof:** admin no-nonce `POST plugins=../../../rt_secret_dir` → 301; zip written to `/wp-content/rt_secret_dir.zip` containing `/var/www/rt_secret_dir/secret.txt` (a file **outside the web root**); **unauth** `GET /wp-content/rt_secret_dir.zip` returned the canary. 
- **Escalation (§I):** CSRF→arbitrary-file-read→public-exfil; the init-time cleanup only globs the plugin's own `plugins/` dir, so a traversed-out zip **persists → no race** needed. Read/disclosure + arbitrary `.zip` write location; **no code execution proven** (honest ceiling). CVSS 6.5.
- **CVE due-diligence:** `probably_new` — no existing advisory (NVD/WPScan/Wordfence/Patchstack searched; only unrelated export/import plugins surfaced). Filed as one report covering both export pages (F-2 flaw-unit).
- **Venue:** WPScan (Patchstack conditional — CSRF must chain to an accepted write and the direct path is admin-gated; Wordfence OUT <50k).
- **PoC:** `poc/wp_export-plugins-and-templates_1.3_csrf-path-traversal-file-read/` (check_poc.py clean; poc.py reproduces VULNERABLE).

## Documented but NOT packaged (real defects, below VDP bar — §F honesty)

- **subscription 1.11.2 · Ajax.php:25/:91** — `install_woocommerce_plugin` / `activate_woocommerce_plugin` are `wp_ajax_` with **no cap/nonce** (sibling `install_integration_plugin` has both). Genuine missing-authorization, but **non-exploitable in the supported config**: the plugin header `Requires Plugins: woocommerce` blocks activation without WooCommerce active, the slug is hardcoded `woocommerce`, and with WC present the install/activate calls no-op. Negligible impact. (KB: closed as manual-FP with this reason.)
- **subscription 1.11.2 · Paypal.php:728** — unauth PayPal-webhook `cert_url` (from the `PAYPAL-CERT-URL` header) → `esc_url_raw` → `wp_remote_get` (not `_safe_`). Real blind SSRF **but gated behind the PayPal gateway being configured with valid API creds** (`get_paypal_access_token` else `wp_die(401)`), and SSRF is Patchstack-excluded (zero-day/mVDP only) → WPScan at best. Not reproducible in the lab without live PayPal creds; recorded as source-identified, reachability-limited.
- **woo-exchange-rate 17.5.0 · Exchange_Rate_Settings_Page.php:232** — `save_action()` writes an exchange rate with **no nonce** (siblings `remove_action`/`bulk_actions` verify one) → CSRF price manipulation against a logged-in admin. Source-confirmed; WPScan-tier moderate CSRF. Not packaged this round (bandwidth spent on the two unauth/higher-impact confirmations).

## High-risk class coverage (§H) — all 10 read via fan-out

- **SQLi:** candidates considered on subscription (Stats/JOINs), woo-exchange-rate (Model), wpupper (report page) — all `->prepare`/format-array/whitelist; **0 real**. Notably the confirmed wpupper unauth path was checked for SQLi and refuted (whitelisted orderby/order, esc_sql/esc_like, converted dates).
- **XSS:** adv-geoip `redirect_rules` echo = fixed literal `style` (value never output) → FP; wpupper share links `rm_tags`+`esc_*`; **0 real**.
- **SSRF:** subscription PayPal `cert_url` (real but config-gated/blind, documented); all other `wp_remote_*` were fixed/constant destinations. **1 documented, WPScan-only.**
- **RCE / POI:** 9 axis POI candidates on subscription + adv-geoip — every writer is plugin-controlled scalars/arrays (timestamps, role names, plan arrays, core `active_plugins`, cert PEM) with **no attacker-serialized input and no gadget lib** (vendor/ = composer autoloader). **0 real.** Menu.php:486 `maybe_unserialize` runs over the site's own meta in a manage_options+nonce action.
- **Upload:** export-plugins is export-only (no import/upload path); **0 real** (the confirmed issue there is path traversal on the export sink, not upload).
- **BAC (§H-BAC):** A-type deprioritized (adv-geoip `dismiss_upgrade_notice` self-scoped user-meta; subscription onboarding manage_options). **B-type = the two confirmations** (wpupper unauth report; export-plugins CSRF file read).
- **VDP-qualified shapes present (§H-7c):** yes — one unauth Missing-Authorization/data-exposure (C1) and one CSRF→file-read (C2). Both WPScan.

## Lab hygiene

Verified in a clean lab (WP 7.0.1 / PHP 8.3.32, no other active plugins). Test artifacts (mu-plugin probe, subscriber user, seeded private post + report row, `/var/www/rt_secret_dir` canary + public zip, `WP_DEBUG`/`WP_DEBUG_DISPLAY` toggles) removed and restored after verification.
