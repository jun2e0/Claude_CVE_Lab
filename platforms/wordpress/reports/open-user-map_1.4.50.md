# Vulnerability Scan Report — `open-user-map` v1.4.50

- Generated: 2026-09-01 06:17:43Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ed580d5363cf5c104f3df8c9f4edb31c062cde3e5408ec23fd02d0f56459e1db`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 62 |
| 🟣 authz_review | 5 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 5 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `inc/Base/BaseController.php:1642` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/Base/BaseController.php
+++ b/inc/Base/BaseController.php
@@ -1642 +1642 @@
+                                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                                     if ( move_uploaded_file( $tmp, $file_fullpath ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Base/BaseController.php:1207` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:oum_toggle_vote`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_toggle_vote() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['oum_vote_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Base/BaseController.php:1210` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:oum_get_vote_count`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_get_vote_count() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['oum_vote_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Base/BaseController.php:1216` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:oum_get_location_bubble`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_get_location_bubble() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Base/BaseController.php:1206` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:oum_toggle_vote`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_toggle_vote() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/Pages/Settings.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:oum_dismiss_getting_started_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax getting_started_dismiss_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-add-region.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_map_style)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-add-region.php:75` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_hide_tiles)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-add-region.php:76` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_clickable)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-edit-region.php:55` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_map_style)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-edit-region.php:80` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_hide_tiles)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-edit-region.php:81` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_clickable)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-location.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_clickable)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-location.php:189` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_currentlocation)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-location.php:253` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_hide_tiles)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-location.php:256` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_clickable)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:302` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_add_location)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:310` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_add_location)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:317` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_add_location)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:435` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_map_style)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:500` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_url)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:525` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_url)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:780` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_hide_location_popup)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:892` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_clickable)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:950` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_fixed_map_bounds)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:975` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_map_style)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1018` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_hide_tiles)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1021` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_image_clickable)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1064` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_cluster)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1079` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_scrollwheel_zoom_map)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1098` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_fullscreen)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1226` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_add_location)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1340` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_auto_publish)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1448` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_title)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1456` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_title_required)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1717` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_address)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1724` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_address_autofill)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1731` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_hide_address)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1738` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_gmaps_link)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1769` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_description)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1777` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_description_required)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1816` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_image)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1824` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_image_required)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1878` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_audio)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:1886` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_audio_required)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:2238` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_searchbar)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:2318` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_searchaddress_button)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:2345` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_searchmarkers_button)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:2612` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_regions)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:2670` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_enable_location_date)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/page-backend-settings.php:2870` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_custom_js)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:62` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_form_headline)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:78` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_title_label)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:88` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_title_maxlength)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:164` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_map_label)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:171` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_map_style)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:173` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_map_style)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:240` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_title_maxlength)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:264` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_title_maxlength)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:288` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_title_maxlength)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:317` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_ui_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:361` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_ui_color)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:496` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_address_label)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:507` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_description_label)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:508` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_description_required)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:511` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_description_required)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:521` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_upload_media_label)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/partial-map-add-location.php:547` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_max_image_uploads)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/partial-map-add-location.php:611` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_ui_color)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `templates/partial-map-add-location.php:613` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_submit_button_label)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `templates/partial-map-add-location.php:620` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_ui_color)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `templates/partial-map-add-location.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_thankyou_headline)

**Suggested fix (diff):**

```diff

```

### ⚫ XSS — `templates/partial-map-add-location.php:637` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=oum_thankyou_text)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          open-user-map
Version:         1.4.50
Finding:         file_upload via move_uploaded_file
Status:          inconclusive_authgated
Candidates:      68  FalsePositives(x-verified): 5
Root Cause:      if ( move_uploaded_file( $tmp, $file_fullpath ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
