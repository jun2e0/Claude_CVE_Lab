# VDP Round 20260830_214430 — narrative summary

- **Band:** 1,000–30,000 active installs (user-specified)
- **Mode:** VDP (`pick_targets --count 10 --vdp` = 3-year freshness filter; 10-target subagent fan-out for engine-1)
- **Seed:** 7174663
- **Selection:** freshness [VDP] kept last_updated ≥ 2023-08-30, dropped 523 stale from a 1,045-target band pool; directory cache `popular_60_pp250_band1000.json` age 5.9h.
- **Engine-1:** 10 parallel subagent source readers (one per target), Bash `grep -rn` source-first, §H/§H-7 VDP-class targeting. Backstops: bulk_scan engine0/1b/2(semgrep)/4/7/8 all ran (none disabled).

## Machine gate (coverage_reconcile) — authoritative

```
Targets 10 / Candidates 40 / Confirmed 1 / Manual-FP 39 / UNREAD 0
Entry-point sweep (§H-7c): 완주 10/10, entry-points 35, NO-GUARD 4, nopriv+nonce-only 8, unguarded∩sensitive 1
engine7 axes (§H): authbypass 2/2, nonce 6/6, sqli 2/2, ssrf 1/1
GATE: PASS (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=10/10)
```

## §H five-class coverage (unauth SQLi/XSS/SSRF/RCE/upload) + rest

Every target was read source-first by a subagent; per-class coverage is honest ("reviewed clean" ≠ "not looked at"):
- **SQLi:** all $wpdb calls prepared across the round (validar-certificados, superfrete, cev, notification-for-telegram). Axis 2/2 closed. 0 confirmed.
- **XSS:** notification-for-telegram 9 reflected-XSS candidates on `echo $_GET['page']` → all FP (WP admin routing requires the exact registered slug, so no payload routes to the callback; also manage_options-gated). 0 confirmed.
- **SSRF:** superfrete OAuth proxy + telegram/surecart calls → hardcoded vendor hosts, attacker controls only a query param. 0 confirmed.
- **RCE / POI:** no unserialize of request data, no dynamic include/eval of input anywhere. 0 candidates.
- **File upload/delete/download / LFI:** none present in scope. 0.
- **Auth bypass / privesc / options-write / IDOR / BAC:** see confirmed + notable below.

## Confirmed (1)

**superfrete 3.3.4 — Unauthenticated IDOR / Missing Authorization on `wp_ajax_nopriv_superfrete_update_address`** (CWE-639/862, CVSS 5.3 `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`).
- `handle_superfrete_update_address()` (`app/App.php:461`) has no capability/ownership check; only guard is `wp_verify_nonce(..., 'superfrete_update_address_nonce')` — and that nonce is printed to logged-out visitors on `wp_footer` (`app/Helpers/SuperFrete_Notice.php:52`) = uid-0 shared token, not authorization (§G-2).
- Dynamically confirmed (engine3): logged-out POST with the anon nonce mutated arbitrary order 843/844 — empty shipping fields filled with attacker data, populated `state='RJ'` NOT overwritten (empty-only guard, line 503), `_shipping_number` ORIG-123→666 and `_shipping_neighborhood` written unconditionally.
- **Escalation pass (§I):** overwrite of populated fields ✗ (empty-only guard, proven); reach sensitive objects ✗ (only shipping data written); **breadth ✓** (sequential order_id, no ownership → sweep all orders). Integrity stays Low → CVSS held at 5.3.
- **CVE due diligence (§F-3-R):** no prior disclosure for `superfrete` — Patchstack per-plugin page 404, Wordfence none, NVD none (cve_check `probably_new`), no web hits (2026-08-30). WPScan page not auto-fetchable (403) → manual browser recheck recommended before actual submission (§F-3-D).
- **Venue:** **WPScan** (Patchstack processes order-IDOR only for mVDP scope, and `superfrete` is not in mVDP; Wordfence installs 1,000 < 50,000).
- PoC packaged: `poc/wp_superfrete_3.3.4_unauth-idor-order-address/` (check_poc OK; poc.py runs green end-to-end). Not committed (gitignored 0-day). **Not yet submitted.**

## Notable-but-not-submitted (honesty, §F-3-R / §I-2d)

**customer-email-verification-for-woocommerce 2.8 — headline "unauth account takeover" is DEAD CODE.** `authenticate_user_by_email_link()` (`signup.php:345`, `wp` hook) statically looked like a clean unauthenticated account-creation + auto-login (predictable `secret_code = md5(email.time())`, seeded via nonce-scrapeable nopriv `check_email_exists`). But engine3 disproved reachability: the query is `SELECT email, password FROM cev_user_log`, and the table has **no `password` column** → MySQL "Unknown column 'password'" error → `$wpdb->get_row` returns NULL → `if($result)` never true → `wc_create_new_customer`/`wp_set_auth_cookie` unreachable. (§0-b silent-zero / §E reachability — the subagent rated it medium-confidence and missed the column bug; dynamic verification caught it.)
- Secondary on the same plugin: `resend_otp`/`check_email_exists` (nopriv) reach the WC mailer with an attacker-chosen recipient and no rate limit = **unauthenticated email relay / mail-bombing (low)**. Reachability confirmed (HTTP 200, nonce scraped from front page while logged-out), but the store's own template only (no attacker content control), and delivery not demonstrable in-lab (`wp_mail` disabled). Below submission bar.
- Flow B `authenticate_user_by_email` (`email.php:169`): only flips an existing user's verified flag, gated by unguessable `md5(uid.regtime)`, no login. Not exploitable.

## Clean (8)

wc-multiple-email-recipients 1.5.0 (Settings-API-only, no unauth surface) · simple-cookie-notice 2.1 · related-products-manager-woocommerce 1.6.5 · button 1.1.32 (admin-only gated require) · validar-certificados-de-cursos 1.6.5 (prepared shortcode query) · notification-for-telegram 3.5.2 (HMAC webhook, admin ajax) · wc-wise-gateway 2.2.2 (WC settings only) · custom-login-url 1.0.3 (BAC was an n-day already patched here).

## Lab hygiene

WooCommerce + targets activated for dynamic verification, then fully torn down: test orders deleted, probe files removed (container + host), `cev_user_log` table dropped, seed options deleted, all plugins deactivated + copies removed. Final baseline = **0 active plugins** (matches session start).
