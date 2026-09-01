# mVDP Round (seed 4712) — max-aggressive, chaining, biggest unauth-critical surfaces yet

**Mode:** mVDP `--include-scanned`, maximally aggressive, chaining. Prioritized the highest unauth-critical surfaces and low-install/less-audited targets.
**Targets (10):** marketking-multivendor, wp-reset, wsecure, taboola-pixel (re-pick), eventprime, acymailing (re-pick), yop-poll, contact-form-to-email, rootblox, kadence-blocks.
**Result:** **0 RCE, 0 confirmed.** The two record unauth-critical surfaces — eventprime (427.5, 6 unauth-critical) and marketking (multivendor, 26 authz) — hunted hard on every RCE/privesc/upload/auth-bypass class; all engine "critical/unauth" flags resolved to hardened code or false positives. One low CSRF note. No chain fabricated.

## eventprime 4.3.4.7 (surface 427.5, unauth_critical=6) — comprehensively hardened
- **3× RCE `call_user_func` (Guards:none)** → **FALSE POSITIVE**: `call_user_func($callback, $body[$field])` where `$callback` is a **hardcoded value** from a static `$text_fields`/`$map` array (`'em_type'=>'sanitize_text_field'`); only the array key is request-derived. No arbitrary call.
- **`wp_set_current_user((int)$valid['user_id'])` (REST, Guards:none)** → gated by a **correct HMAC token**: `ep_validate_access_token` base64-decodes `user_id|expires_at|random|signature`, recomputes `hash_hmac('sha256', payload, wp_salt())`, `hash_equals` (timing-safe) + expiry + user-exists. Token **issuance** requires `wp_authenticate`/`wp_authenticate_application_password` + role policy (admin/editor/author) + failed-auth IP throttle. Unforgeable without `wp_salt()`. No auth bypass.
- **Frontend `wp_set_auth_cookie`** (checkout registration): `wp_create_user` → **default role (subscriber)**; auto-logs-in the just-created user; existing-email registration fails (`email_exists`). No privesc/ATO.
- **File upload** (`upload_file_media`, nonce): image **allowlist** + `wp_check_filetype_and_ext` (magic-byte content validation) + `wp_handle_upload` mimes. No arbitrary upload.
- **POI**: `sanitize_serialized_payloads()` blanks any `is_serialized()` input — explicit anti-POI stripping.
- **LFI flags** → FP: emailer `include` uses a **whitelisted** `$section` (`array_key_exists` in `ep_emailer_list()`); the "LFI" `file_get_contents` calls are a **fixed Google reCAPTCHA HTTPS URL**.

## marketking-multivendor 2.1.60 (authz=26, unauth_critical=1) — defended
- **`marketking_save_custom_registration_fields` file field (engine: "NO-EXT-CHECK", AJAX-NOPRIV)** → delegates to **`media_handle_upload()`**, which enforces WP core `get_allowed_mime_types()` (PHP not allowed) + a prior `..._check_errors` type/size check. No arbitrary upload on a default install.
- **`handle_form_become_vendor_loggedin` (Guards:none)** → sets `marketking_vendor_application_pending='yes'` on **`get_current_user_id()` (self)**; the vendor **role is granted only after admin approval** (`marketking_new_user_requires_approval`). Not privesc. **Low CSRF note:** no nonce → a logged-in user could be CSRF'd into submitting a vendor application (trivial impact).
- The 6 `marketking*` nopriv-AJAX authz flags (deactivatelicense/createshipment/disconnectstripe/save-bookable-resource…) are nonce-guarded operational endpoints; nonce is the plugin's `marketking_security_nonce`. (Not deep-verified per-handler this round; flagged for a future ownership-check pass — these write vendor-scoped meta and warrant an IDOR review across vendor boundaries.)

## Others
- **doofinder/acymailing/taboola-pixel/panorama**-class re-picks: prior-hardened.
- **wp-reset / wsecure / yop-poll / contact-form-to-email / rootblox / kadence-blocks**: not deep-read this round (budget spent on the two 400+/multivendor surfaces); no unauth `move_uploaded_file`-without-core-check or raw `unserialize` surfaced in the initial sweep.

## Verdict
The two biggest unauth-critical surfaces of any round to date were both hardened by real engineering (HMAC tokens, content-based file validation, serialized-payload stripping, whitelisted includes, core `media_handle_upload`). No unauth/low-priv RCE, no privesc (vendor application ≠ role grant), no chain fabricated.

**Open thread for a future round:** marketking's per-vendor nopriv-AJAX handlers (createshipment / save-bookable-resource / deactivatelicense) — verify each enforces *ownership* (vendor can only act on their own resources), not just a shared nonce; multivendor IDOR across vendor boundaries is the most likely remaining finding class here.

**Hygiene:** static-only round — no plugin activated, no dynamic artifacts, baseline (0 active plugins) intact.
