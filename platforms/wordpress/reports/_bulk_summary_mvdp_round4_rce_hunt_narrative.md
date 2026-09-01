# mVDP Round (seed 27003) — RCE-chain hunt, lead-auditor line-by-line

**Mode:** mVDP `--include-scanned`. Goal: hunt High+ / chain to RCE; escalate low→high. Lead auditor drove all reading (no subagent fan-out).
**Targets (10):** smartcrawl-seo, cool-timeline, yith-woocommerce-gift-cards, assistant, eduadmin-booking, email-essentials, nelio-popups, taboola, taboola-pixel, acymailing (re-pick — already line-by-line'd & hardened this session).
**Result:** **0 High+, 0 RCE chain, 0 finding.** Every promising lead (plugin-install REST, unauth gift-card apply, unauth booking REST, base64 file-write) was traced and gated. No chain fabricated.

## Deep-read verdicts

**smartcrawl-seo 3.16.4 (surface 139.75) — HARDENED.** Scariest-looking surface of the round:
- REST `/plugincrosssell/install_plugin` + `/activate_plugin` **install/activate plugins** — but `permission_callback => has_permission($req,'install_plugins'/'activate_plugins')` → `current_user_can(cap)`. Admin-only; install pulls only `plugins_api` (wordpress.org) `download_link` by slug (not attacker-controlled). WP REST cookie-auth requires `X-WP-Nonce` → CSRF-mitigated. Not RCE.
- `wp_ajax smartcrawl_upload_config`: `validate_request_data()` = `has_permission()` + `wp_verify_nonce('wds-configs-nonce')`, then `json_decode` (NOT unserialize) → Model → options. No POI, no file write.
- `class-renderable.php:77 include $_path` uses internal template paths (`extract($args)` on internal view args); AJAX handlers cap-gated. High surface = many admin-authored SEO-meta vdp heuristics.

**yith-woocommerce-gift-cards 4.37.0 (surface 52.5) — HARDENED.**
- `wp_ajax_nopriv_yith_ywgc_save_email_settings` / `save_mail_status` **look** like admin funcs exposed unauth, but each enforces `current_user_can('manage_woocommerce')` + `wp_verify_nonce` **inside** the handler → unauth caller skips the body. Redundant nopriv registration, not exploitable.
- Unauth `ywgc_apply_gift_card_code`: `check_ajax_referer('apply-gift-card')` + `sanitize_text_field($code)` → `get_gift_card_by_code()` → `get_posts(['title' => $code])` (WP_Query `title` var → `$wpdb->prepare("post_title = %s")`). No SQLi.

**eduadmin-booking 5.4.2 (surface 27.75) — HARDENED (unauth-by-design proxy).** 6 REST routes `permission_callback => __return_true` (public course/event catalog + coupon-validity widget). All inputs (`objectid`, `search`, `orderby`, `subject`, `code`, `eventId`) flow to the **external EduAdmin cloud API** (OData/REST via `EDUAPI()`/`EDUAPIHelper()`), `sanitize_text_field`'d; results rendered with `esc_html`/`esc_attr`. `template` param only selects an `'A'`/`'B'` branch (includes are fixed paths → no LFI); `baseUrl` arg is ignored (uses `get_home_url()` → no SSRF); no local `$wpdb`. No local SQLi/LFI/XSS/SSRF.

**cool-timeline 3.4.0 (surface 77.5, dataflow=10) — HARDENED.** All `wp_ajax_` authed (migration + bundled codestar-framework). CSF `csf_..._ajax_save` gates `current_user_can('manage_options')` (patched CSF). No nopriv; dataflow=10 were admin CSF option flows.

**assistant 1.5.5 (surface 30.75, high_risk=4) — HARDENED.** REST controllers (Beaver Builder Assistant) gate every route with `current_user_can('edit_others_posts')` / `edit_post`. Dangerous ops cap-gated.

**email-essentials 6.0.7 — HARDENED.** `extract_attachments` `file_put_contents($tmp.'/'.basename($filename), base64_decode($content))` is reached only from resend-failed-email, gated by `current_user_can('manage_options')` + `wp_verify_nonce('wpes_resend_email_'.$email)`; writes to a random `uploads/.wpes/<rand>/` dir and **deletes on shutdown** (same request). `basename()` blocks traversal. Admin-only + transient → not RCE. `wp_ajax_nopriv_..._get_ip` returns caller IP (trivial).

**nelio-popups / taboola / taboola-pixel — surface 0.0**, no unauth entry or request→sink in the sweep.
**acymailing 11.0.4 — re-pick**; line-by-line'd earlier this session (hardened: unauth front router int-cast IDs, hash_equals webhook, HMAC autologin blocking admins).

## Verdict
RCE not reachable: the plugin-install REST is `install_plugins`-capability-gated; the only unauth financial handler (gift-card apply) is prepared (`get_posts` title); unauth booking REST proxies to a third-party cloud API with no local sink; the base64 file-write is admin+nonce+transient. No request→`unserialize`, no unauth arbitrary file write, no unauth SQLi. No low-severity primitive leaked a secret or reached a sink to chain upward. No chain fabricated.

Coverage: smartcrawl/yith-gift-cards/eduadmin/cool-timeline/assistant/email-essentials line-traced on their unauth+sink surface; the three 0.0 targets got a sink sweep.

**Hygiene:** static-only round — no plugin activated, no dynamic artifacts, baseline (0 active plugins) intact.
