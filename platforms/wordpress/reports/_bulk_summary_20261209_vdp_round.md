# Round Report — 20261209 (VDP mode)

- Mode: **VDP** (`--vdp`, 3-year freshness), 1 round, **10-agent fan-out** engine1
- Band: installs **10000–100000** (user's call)
- Picker: `pick_targets.py --count 10 --min 10000 --max 100000 --random --seed 448201 --auto --vdp`
  - freshness [VDP]: `--max-age-years 3` → keep last_updated >= 2023-12-09; **dropped 0 stale + 0 unknown-age**
  - **auto top-up:** only 8 unscanned left in band → topped up with 1392 whose upstream code changed (`rescan:updated-upstream`)
  - pool: 10/1400; directory cache fetched fresh (`popular_60_pp250_band10000.json`, 3000 plugins, 31s); band-scan stopped after 3 pages below 10000
- Bulk scan: all backstops ON (engine0/1b/2/4/7/8). Log: `_bulklog_20261209_vdp.txt`
- engine1: **10 subagents, one per target**, each independently rebuilt the attack surface via `grep -rn` and targeted VDP classes. Fan-out token spend ~**1.2M+** (10 agents).

## Result: 10 targets, **0 confirmed**

Every scanner candidate (51 across the round) resolved to a false positive, admin/nonce-gated flow, vendored-framework config, or kses/escape-neutralized output. No confirmable unauth/low-priv finding.

| plugin | ver | top scanner lead | fan-out verdict |
|---|---|---|---|
| password-protect-page | 1.9.29 | OPTIONS_WRITE ×7, BAC, POI ×3 | CLEAN — password check strict `===` + empty-meta guard (no gate bypass); SQLi uses admin role slugs / internal IDs; POI `unserialize(allowed_classes=>false)`; all admin AJAX cap+nonce |
| yith-woocommerce-request-a-quote | 2.57.0 | RCE ×2, LFI ×2, XSS, BAC, POI ×4 | CLEAN — RCE `call_user_func` callback from hardcoded field config (edit_post gated); unauth `ajax_add_item` session injection neutralized by `wp_kses_post` on all 3 sinks (self-scope); LFI/POI admin-framework only |
| flash-toolkit | 1.2.7 | OPTIONS_WRITE ×2, POI ×8 | CLEAN — POI hints are `update_*meta` WRITES not unserialize; all saves edit_post/manage_options+nonce; stored XSS needs manage_categories |
| header-footer-builder-for-elementor | 1.3.6 | LFI ×2, BAC ×2 | CLEAN — LFI hint is page-ID array (`array_map intval`); preview path edit_post+nonce; BAC is WP-core `wp_nonce_url` install/activate; 13 AJAX all cap+nonce |
| packlink-pro-shipping | 4.4.10 | header-injection, open-redirect, XSS ×3 | CLEAN (confirmed) — `validate_internal_call` gates internal controllers; redirect/header hints require administrator + stored Packlink URL; views echo internal transients. **Residual (weak):** `Web_Hook` (unauth, is_internal=false) authed only by "a token exists in config", no per-request HMAC → order re-sync abuse; impact bounded (data pulled authoritatively from Packlink, attacker supplies only reference). Missing-webhook-auth, low/medium business-logic — not a strong submission |
| formlayer | 1.1.4 | FILE_UPLOAD (unauth-critical), SSRF | CLEAN — SSRF URL hardcoded `hcaptcha.com/siteverify`; unauth `file`-type upload has no plugin ext check but `wp_handle_upload` keeps `test_type` default-on → WP core MIME check rejects `.php` for unprivileged user. **Residual:** relies solely on WP-core default MIME gate (optional dynamic negative check) |
| shariff | 4.6.23 | RCE, SSRF | CLEAN — RCE hint is a hex-decoder closure (no `/e`, no dynamic call); unauth REST `url` pinned to site host + published permalink, service fetches hardcoded hosts; XSS wp_kses both ways |
| contact-form-7-simple-recaptcha | 0.2.0 | LFI (high), XSS | CLEAN — LFI include is `$tabs` whitelist + manage_options gate; XSS line is non-reflected ternary (static literals only); all savers nonce+manage_options |
| auto-sizes | 1.8.0 | (none, surface 0.0) | CLEAN — zero request-reading entry points; only passive output filters on block/post content |
| spinupwp | 1.9.1 | (none, surface 0.0) | CLEAN — MagicLogin unauth endpoint cryptographically gated by server-only HMAC secret + only loads on SpinupWP host; purge is manage_options+nonce; cache keys md5 (no traversal) |

## 5-class + BAC coverage (sign-off)
- **SSRF:** reviewed (shariff REST fetch, formlayer hcaptcha, packlink webhook, spinupwp) — all hardcoded/pinned hosts, no request-controlled host
- **XSS:** reviewed (yith session injection, shariff headline, packlink views, cf7 ternary, flash widgets) — kses/escape-neutralized, admin-set, or non-reflected
- **SQLi:** reviewed (password-protect-page db layer, formlayer, packlink migrators) — `$wpdb->prepare` / admin role slugs / internal IDs
- **RCE / file upload:** reviewed (yith metabox callback, formlayer unauth upload, shariff hex decoder, packlink task executor) — hardcoded callbacks / wp_handle_upload MIME gate / internal queue
- **POI:** reviewed (password-protect allowed_classes=>false, flash update_meta writes, yith/packlink admin meta) — no attacker-fed unserialize
- **BAC / missing-auth:** reviewed (header-footer install path, packlink Web_Hook, yith onboarding, spinupwp) — WP-core nonce gates / admin-context nonces; packlink Web_Hook = weak residual noted above

## Residuals
1. **formlayer** unauth `file`-type upload — **dynamically confirmed NOT exploitable (engine3, 2026-12-09).** Installed formlayer in the lab, created a published `formlayer_form` with a `file` field, minted the unauth `formlayer-frontend` nonce (user 0), and POSTed to `admin-ajax.php?action=formlayer_submit_form` with no cookies:
   - `evil.php` (+ spoofed `image/png` MIME) → `{"success":false,..."Sorry, you are not allowed to upload this file type."}`
   - `evil.phtml` → same rejection
   - positive control `ok.png` → `success:true`, file stored in `uploads/2026/12/` (proves the endpoint is reachable unauth and functional — the rejections are real, not silent failures)
   `wp_handle_upload` keeps `test_type` default-on → WP core MIME/extension check blocks executable types for the unprivileged user; no `file`-field bypass. Lab apparatus cleaned up (test post, upload, plugin copy, temp PHP all removed).
2. **packlink-pro-shipping** `Web_Hook` missing per-request authentication — bounded impact (order re-sync abuse, no data injection). Business-logic / CWE-306; weak submission. Not dynamically tested (low value).

## Next
Clean VDP round — no PoC, no venue submission, no CVE 실사 (nothing confirmed). Lab untouched (no engine3 run).
