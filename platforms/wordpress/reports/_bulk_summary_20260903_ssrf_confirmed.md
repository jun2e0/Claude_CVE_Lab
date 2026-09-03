# mVDP Round — 20260903 (e2pdf SSRF confirmation)

**Continuation of:** `_bulk_summary_20260903_075051.md` follow-up item "e2pdf SSRF"
**Mode:** mVDP, most-aggressive / persistent / chain-low→high→RCE / new-CVE-focused

## Result: 1 confirmed new vulnerability (e2pdf 1.32.43 Unauthenticated Full-Read SSRF)

### e2pdf 1.32.43 — Unauthenticated SSRF via CF7 Image Element

**Status:** CONFIRMED (dynamic PoC) — probably_new (no prior SSRF CVE for e2pdf)

**Root cause:** `classes/helper/e2pdf-image.php:192-205` — `get_by_url($url)` calls
`wp_remote_get($url, array('sslverify'=>false))` with no host/scheme/IP validation.

**Attack chain (unauthenticated):**
1. CF7 form submission via REST API (no login, no nonce required)
2. `wpcf7_before_send_mail` hook → e2pdf `filter_mail_body()`
3. Finds `[e2pdf-attachment id="N"]` in mail body → `e2pdf_attachment()` shortcode
4. `template->fill()` → iterates elements → for `e2pdf-image` type:
5. `render_shortcodes()` → CF7 `filter_message()` replaces `[your-url]` with submitted value
6. `field->render()` → `get_image($value)` → falls through to `get_by_url($value)`
7. `wp_remote_get($attacker_controlled_url)` — full response body returned (base64)

**Dynamic proof:**
- CF7 form + e2pdf template with `e2pdf-image` element bound to `[your-url]` mail tag
- Submitted `your-url=http://internal-secret/secret.json` as unauthenticated user
- SSRF log: `[03:28:47] HTTP_REQUEST: http://internal-secret/secret.json` with stack trace confirming `get_by_url <- get_image <- render <- render_shortcodes <- fill <- e2pdf_attachment`
- Response body (base64): `eyJydF9pbnRlcm5hbF9zZWNyZXQiOiJTU1JGLVJFQUNIRUQtSU5URVJOQUwtT05MWS1hMWIyYzMi...`
  Decodes to: `{"rt_internal_secret":"SSRF-REACHED-INTERNAL-ONLY-a1b2c3"}`

**Free-version verification:** No `is_extended`/`is_pro`/license gating in the SSRF path. CF7 extension, template/element creation, and `get_by_url()` are all free-version features. License key error occurs in `render()` (PDF API call) which runs AFTER `fill()` — SSRF fires regardless.

**CVE dedup:** Searched Patchstack, Wordfence, WPScan, NVD. Known: CVE-2024-31373 (CSRF), CVE-2023-50849 (SQLi). No prior SSRF CVE. Status: `probably_new`.

**Venue:**
- Patchstack mVDP — IN (e2pdf is registered)
- WPScan — IN

**Impact bounds:**
- Full-read SSRF (not blind): response body extractable
- GET requests only (no write primitive)
- Cloud metadata (169.254.169.254), localhost services, internal network reachable
- Config-dependent: requires admin to have created CF7+e2pdf template with image element bound to form field
- No rate limiting by e2pdf on submissions

**CVSS 3.1:** 7.5 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N

**Chaining:** SSRF → internal service data exfiltration confirmed. No write primitive (GET only), so no RCE chain. Chaining gate satisfied (attempted; does not rise beyond data exfiltration).

**PoC package:** `poc/wp_e2pdf_1.32.43_unauth-ssrf/` — submit.md (A/B/C sections), poc.py, VERIFY.md

## Five-class coverage (this continuation)
- **SSRF:** 1 confirmed (e2pdf — full-read, unauthenticated, config-dependent)
- **SQLi/RCE/POI/XSS/BAC:** not re-examined (covered in parent round)

## Hygiene
- Debug scripts removed: setup_ssrf_*.php, debug_ssrf*.php, debug_render*.php
- SSRF logger mu-plugin removed: rt_ssrf_logger.php
- Test data cleaned: CF7 form 250 deleted, e2pdf template 1 + elements + pages purged
- CF7 + e2pdf deactivated, no active plugins remaining
- No third-party infrastructure contacted
