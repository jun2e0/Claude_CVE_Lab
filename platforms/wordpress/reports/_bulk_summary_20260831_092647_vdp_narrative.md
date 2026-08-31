# VDP Round 2 — narrative summary (band 1k–30k, seed 2891260)

- Date: 2026-08-31
- Mode: **VDP** (`--count 10 --vdp`, 3-year freshness filter)
- Band: active installs **1,000–30,000** (user-specified; same band as the prior round)
- Seed: 2891260 · order=random · intake=band-scan (popular sort, early-terminate, cache hit 0.5h)
- Freshness `[VDP]`: kept last_updated ≥ 2023-08-31; **dropped 522 stale** from the band pool
- Machine coverage line: `Targets 10 / Candidates 107 / Confirmed 3 / Manual-FP 104 / UNREAD 0`
- Result: **3 confirmed vulnerabilities** (1 new Medium + 2 low, all WPScan-tier); companion auto-report `_bulk_summary_20260831_083619.md`

## Method

1. `pick_targets.py --auto --vdp` → 10 fresh targets (all distinct from round 1).
2. `bulk_scan.py` (engine 0/1b/2/4/7/8) → recon maps + downloads.
3. **VDP fan-out (multi-agent):** Workflow of **24 agents, 0 errors, ~2.24M subagent tokens, ~18 min** — 10 read agents (source review targeting VDP classes §H/§H-7, each self-refuting) + 14 adversarial verify agents on the survivors/top-class candidates.
4. **engine 3 dynamic confirmation (local Docker)** of all 3 surviving-real findings.
5. **CVE due diligence (engine 6)** on each confirmed finding; **chaining (§I)** traced; **venue.py** headers generated.
6. Coverage gate `coverage_reconcile.py` → **GATE: PASS (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=10/10)**.

## Confirmed findings (3)

### 1. ⭐ wp-worthy ≤ 1.7.5 — Subscriber Broken Access Control → all users' secret private VG WORT markers (NEW, Medium)

- **Root cause:** `reportMarkers()` (`wp-worthy.php:332`, `admin_post_wp-worthy-report-csv`) has **no `current_user_can()` and no `verifyNonce()`** — the only one of ~35 admin_post handlers with neither — and its query at `wp-worthy.php:6125` selects `public,private` from the shared `worthy_markers` table with **no `userid` predicate**, streaming every row to the caller as text/csv.
- **Access:** any authenticated user, **Subscriber** minimum. **CVSS 3.1 6.5** `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`.
- **Dynamically confirmed:** a Subscriber owning 0 markers received user id 1's seeded secret `SECRETADMINPRIV00000000000000ZZ` (HTTP 200 text/csv); logged-out → HTTP 400; sibling `export-csv` → `Missing Nonce` fatal (nonce + userid-scoped), proving the omission. `poc.py` validated (EXIT 0).
- **CVE-DD:** `probably_new`. Only prior wp-worthy CVE is CVE-2023-24417 (CSRF, ≤1.6.5, fixed 1.7.0) — different class; no BAC/Missing-Auth/Sensitive-Data advisory exists (WPScan/Patchstack/Wordfence/NVD).
- **Chaining (§I):** read-only export; no write/RCE escalation. The disclosed data *is* the impact — private markers authenticate VG WORT royalty claims (readme: "cannot be guessed"). Terminates at confidentiality-only cross-user secret disclosure.
- **Venue:** **WPScan** (Patchstack conditional — secret credentials arguably meet the sensitive-object bar; Wordfence OUT, installs < 50k). PoC packaged: `poc/wp_wp-worthy_1.7.5_subscriber-broken-access-control-marker-disclosure/`.

### 2. revenue (WowRevenue) 2.2.13 — Unauthenticated coupon-code disclosure (Low)

- **Root cause:** REST route `/wp-json/revenue/v1/custom-coupons` (`class-revenue-next-order-coupon.php` ~:342) uses `permission_callback => '__return_true'` and returns every next-order coupon's `post_title` (working code) to anonymous clients.
- **Access:** **unauthenticated**. **CVSS ~5.3** `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`.
- **Dynamically confirmed:** anonymous `GET /wp-json/revenue/v1/custom-coupons` → HTTP 200 `[{"id":"846","title":"RTSAVE10"}]`.
- **Honest impact limit:** the codes are **not redeemable** by anonymous attackers (`revx_validate_coupon_eligibility` gates redemption to per-campaign eligibility meta); only `id`+`title` leak (`coupon_amount` not returned). Confidentiality-only, low.
- **CVE-DD:** `probably_new` but adjacent — CVE-2025-62070 (Missing Auth ≤1.2.13, Subscriber) and CVE-2026-2001 (`install_activate_plugin` ≤2.1.3, RCE) exist; neither names this route, both are Subscriber-level, both below 2.2.13. Dedup owed before submission.
- **Venue:** **WPScan** (`SENSITIVE DATA DISCLOSURE`). PoC: `poc/wp_revenue_2.2.13_unauth-coupon-code-disclosure/`.

### 3. revenue (WowRevenue) 2.2.13 — Unauthenticated no-nonce postmeta write (Low)

- **Root cause:** `wp_ajax_nopriv_update_product_views` (`class-revenue-stock-scarcity.php:47`) → handler (~:80-104) has no nonce/capability/ownership check; sink `update_post_meta($product_id, $campaign_id.'_views_counter', $count+1)` (~:103) uses attacker-controlled `$_POST['campaign_id']` as the meta-key prefix.
- **Access:** **unauthenticated**. **CVSS ~5.3** `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`.
- **Dynamically confirmed:** anonymous `POST admin-ajax.php action=update_product_views&product_id=845&campaign_id=INJTEST_RT` → `{"success":true,"data":{"new_count":1}}`; `get_post_meta(845,'INJTEST_RT_views_counter')=='1'`.
- **Honest impact limit:** value is a forced integer increment (not attacker-set), key always suffixed `_views_counter` — cannot overwrite security-relevant meta. Impact = counter tampering + unbounded postmeta-row creation (storage/DB-bloat DoS).
- **CVE-DD:** `probably_new` but adjacent (same WowRevenue cluster). Dedup owed.
- **Venue:** **WPScan** (`NO AUTHORISATION`). PoC: `poc/wp_revenue_2.2.13_unauth-postmeta-write-product-views/`.

## Refuted / not eligible (the honest column)

- **apppresser 4.5.3** — both critical `wp_set_auth_cookie` auth-bypass leads **refuted** (fan-out + verify): the iframe login requires a HS256-verified JWT (JWT_AUTH_SECRET_KEY, no alg-confusion) carrying the token owner's own id; the cookie_auth login requires a per-user AES ciphertext (AUTH_KEY) returned only to the authenticated user. EDD updater SSRF/deserialize/XSS are `update_plugins`-gated with a fixed vendor URL. No surviving vuln.
- **revenue** — `activate_plugin` (durbin/xpo) is the class of the already-published **CVE-2026-2001** (≤2.1.3), not a surviving new unauth issue in 2.2.13; the `!=`-secret auth-bypass axes and direct-SQL-write BAC axes were non-surviving (gated / non-security); REST SQLi is prepared. The dynamic-method-dispatch in `get_campaign_html` is a hardening smell (only zero-arg methods run, no sensitive sink).
- **wp-worthy** — the `update_option` settings loops (5533-5567) are admin_post-only (login + admin context), not low-priv; the open_redirect/XSS at 8350/8352 is a Location header from a trusted SOAP response.
- **wp-links-page 5.0** — the `$wpdb->query` "SQLi" at :654/:657 interpolates an `(int)`-cast `$id`; `wplf_update_from_previous` is nonce-gated low-impact self-write.
- **accessibility 1.0.10** — `update_option` is `manage_options` menu-page-gated (ships a duplicate `trunk/` copy — not loaded).
- **responsive-facebook-like-box 3.1.0** — shortcode-attribute XSS, contributor+ / not site-wide.
- **katex · media-slider · syntax-highlighting-code-block · calculo-do-frete (WC Brasil)** — clean.

## Coverage (machine lines, verbatim)

```
Targets 10 / Candidates 107 / Confirmed 3 / Manual-FP 104 / UNREAD 0
진입점 스윕(§H-7c): 완주 10/10, 진입점 110, NO-GUARD 29, nopriv+논스만 5, 미가드∩민감객체 4
engine7 축(§H): authbypass 5/5, nonce 34/34, sqli 1/1, xss 5/5
GATE: PASS (UNREAD=0, CVE-DD=0, CHAIN=0, SWEEP=10/10)
```

Five-class (§H): SQLi axis 1/1 (all prepared/int); XSS 5/5 (escaped/admin/hardcoded); RCE/upload/SSRF axes ran with 0 stars; auth_bypass 5/5 (all secret-gated). BAC type-B is where the 3 confirmed findings live (unauth + subscriber).

## Cleanup

Lab restored: all target plugins deactivated; test users/product/coupon/marker deleted; helper/setup files removed; `WP_DEBUG_DISPLAY` restored. No third-party systems contacted.
