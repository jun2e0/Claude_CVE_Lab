# mVDP Round (seed 15405) — refreshed scope, max-aggressive RCE hunt

**Setup:** Refreshed `mvdp_scope.json` (Patchstack API, 2026-09-01, 1227 programs — only +1 net vs the 08-28 snapshot, so the pool is essentially unchanged). `--include-scanned`, maximally aggressive, verified reachability + would-dynamic-test any live candidate.
**Targets (10):** doofinder (re-pick), timetics, open-user-map, delete-duplicate-posts, seriously-simple-speakers, e2pdf, recaptcha-woo, slim-seo, hash-elements, variation-swatches-woo.
**Result:** **0 RCE, 0 confirmed.** The two strongest candidates — open-user-map (unauth user-submission + file upload) and e2pdf (template/form `unserialize` = POI) — were hunted hard and both are properly hardened. No chain fabricated.

## open-user-map 1.4.50 (surface 212.5, unauth user-submission) — hardened
Unauth `wp_ajax_nopriv_oum_add_location_from_frontend` lets logged-out users submit map locations with image/audio files — the classic unauth-arbitrary-upload surface. Every vector is closed:
- **Image upload:** extension **allowlist** `[jpeg,jpg,png,webp]` + `is_uploaded_file` + filename **regenerated as `uniqid().$ext`** (validated ext only) → no double-extension, no `.php`.
- **Audio upload:** extension **allowlist** `[mp3,wav,mp4,m4a]`; `$data['..._audio_ext']` is set **only inside the `in_array()` branch**, and the save block is `isset()`-gated — invalid extensions never reach `move_uploaded_file`.
- **Unauth `ajax_get_location_bubble` (engine's "Guards: none" BAC):** `location_row_from_post_id()` enforces `post_type==='oum-location' && post_status==='publish'` → **no IDOR on pending/private submissions**; `build_html()` escapes everything (`esc_attr`/`esc_url`/`wp_kses_post`).
- **Stored XSS in the map JS payload:** the raw-ish fields (geometry via `wp_unslash`, custom_fields, text) are emitted with `json_encode(..., JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT|...)` (partial-map-render.php:322) → `<>&'"` all `\u`-escaped, no `<script>` breakout. `oum_location_text` is `wp_kses_post` on input; custom_fields sanitized per fieldtype. Dev clearly did security work (comments: "only published", "never show private fields in popup", "only allow numeric map values").

## e2pdf 2.x (PDF form/template plugin) — POI neutralized
Many `->unserialize(base64_decode($xml->template->…))` on **template import** (e2pdf-templates.php:526,715,752,755,759) and `->unserialize($last['value'])` on **Caldera form values** (e2pdf-caldera.php:1192) — textbook PHP Object Injection surface. **But the custom wrapper `Helper_Convert::unserialize()` (classes/helper/e2pdf-convert.php:146) uses `@unserialize($value, ['allowed_classes' => false])` on PHP 7+** → no user objects instantiated, no `__wakeup`/`__destruct` gadget fires → **POI not possible** on any modern install. Residual: `e2pdf-formidable.php:1435 $dom->loadXML(file_get_contents($tmp))` — XXE-shaped, but libxml 2.9+/PHP 8.3 disables external entities by default → not exploitable without an explicit opt-in.

## Others (checked, clean/gated)
- **slim-seo 4.10.0 / timetics 1.0.62**: no `wp_ajax_nopriv_` and no `__return_true` REST in the sweep (their REST routes carry real permission callbacks; slim-seo's dataflow=11 is admin meta-box save surface).
- **doofinder** (re-pick): prior round — token-gated feed, `/config` low info-disclosure only.
- **variation-swatches-woo / hash-elements / recaptcha-woo / delete-duplicate-posts / seriously-simple-speakers**: no request-reachable `unserialize`(raw)/`eval`/`move_uploaded_file` without allowlist, no unauth sink in the sweep.

## Verdict
Refreshing the scope did not change the pool (+1 net). The two best RCE candidates were neutralized by good engineering: open-user-map validates every upload with allowlists + regenerated names and emits JS data with `JSON_HEX_TAG`; e2pdf's POI is blocked by `allowed_classes => false`. No unauth/low-priv RCE, no chain fabricated.

**Hygiene:** static-only round — no plugin activated, no dynamic artifacts, baseline (0 active plugins) intact.
