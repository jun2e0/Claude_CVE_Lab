# Vulnerability Scan Report — `autopen-ai-writer` v1.0.0

- Generated: 2026-08-30 07:24:36Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ec845afc03fa84000ea0b018030db6c59b8627470fadb3c445d54e901f245733`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| eligible-candidate | 0 |

## engine1 (manual VDP deep-read) — VDP mode

**Result: candidate 0 (clean). All 6 entry points require `manage_options` + a valid nonce.**

Entry points (all in `admin/class-autopen-admin.php`, all `wp_ajax_*` logged-in — NO `nopriv`):
- `wp_ajax_autopen_validate_api_key` (L162): `check_ajax_referer('autopen-admin-nonce','nonce')` + `current_user_can('manage_options')`.
- `wp_ajax_autopen_manual_start` (L189): same guards.
- `wp_ajax_autopen_manual_step` (L219): same guards.
- `wp_ajax_autopen_get_system_status` (L254): same guards.
- `wp_ajax_autopen_toggle_cron` (L267): same guards; `update_option` targets ONLY the plugin's own option key (`AUTOPEN_OPTIONS_KEY`), toggling `cron_enabled` between 0/1 — no controlled key/value.
- `admin_post_autopen_clear_logs` (L316): `wp_verify_nonce(...,'autopen-clear-logs')` + `current_user_can('manage_options')`.
- Admin menu `add_menu_page` (L47): capability `manage_options`.

No `wp_ajax_nopriv_*`, no `register_rest_route`, no `admin_post_nopriv`, no `add_shortcode`, no `init`/`template_redirect`/`wp_loaded` superglobal handlers, no custom rewrite/query-vars. Positive control: grep found 76 `function` defs (grep works on the gitignored tree).

Five-class hunt:
- **SSRF**: external fetch destination is HARDCODED `https://api.openai.com/v1/` (`class-autopen-api.php:24`, `API_BASE`). `AutoPen_Media::sideload_image` calls `download_url($image_url)` (media L43) but `$image_url` comes from the OpenAI DALL-E API response, and the whole path is only reachable via admin-triggered generation (`manage_options`). Not attacker-controlled, not unauth. Not eligible.
- **SQLi**: no direct `$wpdb` query building in plugin code; all persistence via `update_option`/`get_option`/transients. Clean.
- **XSS**: admin settings only; `display_admin_notices` uses `esc_js`. No unauth output.
- **RCE / POI**: no `unserialize`/`eval`/dynamic include of user input; media `require_once` targets are static `ABSPATH` core files.
- **File upload/delete**: `media_handle_sideload` fed by API-generated URL, admin-only.

`update_option` calls all target the plugin's own keys (`AUTOPEN_OPTIONS_KEY`, `autopen_cron_state`, log key) — no arbitrary-option write. `cron_schedules`/`update_option_{key}` filters are internal wiring, not input sinks.

Verdict: no eligible candidate. A well-guarded admin-only AI writer plugin. WP magic-quotes moot (no SQL). Nonces are correctly issued only to `manage_options` users in `enqueue_scripts`.

---

```
======================================
Round Summary

Target:          autopen-ai-writer
Version:         1.0.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 0
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
