# Manual Deep-Review — Round #3 2026-07-18 (≥1000 installs, Claude = engine1)

Protocol: [DIAGNOSIS_PROTOCOL.md](../DIAGNOSIS_PROTOCOL.md) — scripts = engine0 recon + engine2/4 backstop; Claude deep-reviews the top-N by attack surface.

- Targets: `pick_targets.py --min 1000` → 26 unscanned, 1000–2000 installs.
- engine0 recon (`bulk_scan.py`): 69 candidates / 17 x-verified FP.
- Prioritized by **attack surface (unauth exposure)**, not candidate count:

| deep-reviewed | unauth surface | result |
|---|---|---|
| listdom 5.7.0 | **41 nopriv-AJAX**, REST 33, up 12 (272k LOC) | dangerous handlers guarded → FP |
| mapsvg-lite 8.15.0 | REST 146, up 14 | dead code / internal redirects → FP |
| comments-import-export-woo 2.5.1 | AJAX 8 (2-engine candidates) | admin import, sanitized → FP |
| academy 3.8.5 (LMS) | REST 35, SC 30 | dispatcher nonce+cap guarded → FP |
| suredash 1.10.0 | 3 nopriv, REST 11 | hardcoded-host SSRF → FP |
| smartvideo 2.3.0 | upload accelerator | auth+cap+ownership gated → FP |
| auto-advance-gravityforms 5.0.5 | 32 candidates | all vendored Freemius SDK → FP |

N(deep-reviewed) = 7. Shallow (map-only) = 19.

## Result: no confirmed unauth/high-value vulnerability this round.

Key manual findings (why the top candidates are NOT exploitable):

- **listdom** — the `lsd_dashboard_*` handlers ARE registered `nopriv`, but:
  - `delete()`/`save()`/`profile_save()` enforce ownership/capability (`edit_post`, `edit_user`, author==current-user); unauth (user 0) is blocked.
  - `upload()` is nonce-gated + guest-mode/`upload_files` and restricts to `jpeg/jpg/png/webp` + `wp_handle_upload` mime enforcement → image-only, **no PHP/RCE**; unauth path only when guest-submission is intentionally enabled.
  - `hooks.php:164` "raw" endpoint XSS: `$_REQUEST['lsd-style']` is **whitelisted** via `LSD_Styles::details()` then used only as a `switch()` selector; never echoed. `register.php:63` uses `sanitize_email()`. Both FP.
- **mapsvg-lite** — `download.php` (`echo $_POST['svg_file']`) is **dead code** (`die();` + `/* */` comment, `@deprecated`). Router "open redirects" target `home_url()` + rawurlencoded internal path. FP.
- **suredash** — `wp_remote_get` targets hardcoded `oauth2.googleapis.com`; host not user-controlled → not SSRF.
- **smartvideo** — chunk-upload is `wp_ajax_` (not nopriv) + `is_user_logged_in()` + `current_user_can('upload_files')` + `edit_post` ownership. FP for unauth.
- **academy** — `call_user_func($details['callback'],…)` uses an **internal action registry** (not `$_POST`) + `wp_verify_nonce` + capability. Not RCE.
- **comments-import-export-woo** — `$_POST` values are `sanitize_text_field`'d + `wp_json_encode`'d on an admin import screen. FP.
- **auto-advance-for-gravity-forms** — all 32 candidates in bundled `freemius/` SDK. Vendor noise.

## Honest coverage gaps (not exhaustively audited)
- listdom auth-flow nopriv handlers (`lsd_reset_password`, `lsd_forgot_password`, `lsd_resend_verification`, `lsd_login`, `lsd_checkout`) — not deep-audited (password-reset-poisoning class).
- academy `allow_visitor_action`-flagged actions — the visitor-permitted handlers not each traced.
- mapsvg-lite's 146 REST routes — only the flagged candidates reviewed, not each `permission_callback`.

## KB impact
- 50 candidates → `failed.json` as manual FP (dead code, hardcoded-host SSRF, whitelist, ownership/cap guards, `$_FILES` tmp, internal callback map, vendored Freemius).
- KB after round: findings 1748 / confirmed 7 / candidates 1678 / false_positives 1035.

## Round Summary
```
Targets: 26   N(deep-reviewed): 7   Shallow: 19
Candidates(engine0): 69   x-verified FP: 17   Manual-FP recorded: 50
Confirmed this round: 0
VDP-submittable: 0
Standing confirmed finding (prior round): mycred-toolkit unauth Missing Authorization (CWE-862)
```
