# Vulnerability Scan Report — `maxgalleria` v6.5.3

- Generated: 2026-07-20 14:47:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a21dff2fd421a451233553f948fa79010344b5162a331f80f438bb1907dace73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 30 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `maxgalleria-image-gallery.php:506` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/maxgalleria-image-gallery.php
+++ b/maxgalleria-image-gallery.php
@@ -506 +506 @@
+				// FIX: use an allowlist; validate_file($_POST['bulk-action-select']) and restrict to a known base dir
 				if ($_POST['bulk-action-select'] == 'include') {
```

### 🔵 LFI — `maxgalleria-video-gallery.php:137` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/maxgalleria-video-gallery.php
+++ b/maxgalleria-video-gallery.php
@@ -137 +137 @@
+				// FIX: use an allowlist; validate_file($_POST['bulk-action-select']) and restrict to a known base dir
 				if ($_POST['bulk-action-select'] == 'include') {
```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-image-gallery.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:include_single_image_in_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax include_single_image_in_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-image-gallery.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:include_bulk_images_in_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax include_bulk_images_in_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-image-gallery.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exclude_single_image_from_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax exclude_single_image_from_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-image-gallery.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exclude_bulk_images_from_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax exclude_bulk_images_from_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-image-gallery.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:remove_single_image_from_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_single_image_from_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-image-gallery.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:remove_bulk_images_from_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_bulk_images_from_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-image-gallery.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:reorder_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reorder_images() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-meta.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mg_hide_template_ad`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mg_hide_template_ad() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-meta.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mg_hide_gallery_ad`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler mg_hide_gallery_ad() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-meta.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mg_hide_template_ad`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mg_hide_template_ad() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-meta.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mg_hide_gallery_ad`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mg_hide_gallery_ad() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-nextgen.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:import_nextgen_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler import_nextgen_gallery() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-nextgen.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:reset_nextgen_import`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler reset_nextgen_import() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-nextgen.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:import_nextgen_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax import_nextgen_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-nextgen.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:reset_nextgen_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax reset_nextgen_import() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-settings.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:save_general_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_general_settings() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-settings.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_general_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_general_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-video-gallery.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:include_single_video_in_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax include_single_video_in_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-video-gallery.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:include_bulk_videos_in_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax include_bulk_videos_in_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-video-gallery.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exclude_single_video_from_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax exclude_single_video_from_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-video-gallery.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:exclude_bulk_videos_from_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax exclude_bulk_videos_from_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-video-gallery.php:71` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:remove_single_video_from_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_single_video_from_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-video-gallery.php:74` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:remove_bulk_videos_from_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax remove_bulk_videos_from_gallery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `maxgalleria-video-gallery.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:reorder_videos`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reorder_videos() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/templates/image-tiles/image-tiles.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:save_image_tiles_defaults`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_image_tiles_defaults() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/templates/image-tiles/image-tiles.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_image_tiles_defaults`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_image_tiles_defaults() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/templates/video-tiles/video-tiles.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:save_video_tiles_defaults`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_video_tiles_defaults() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/templates/video-tiles/video-tiles.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_video_tiles_defaults`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_video_tiles_defaults() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/media-sources/youtube/youtube.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:save_youtube_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler save_youtube_settings() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/media-sources/youtube/youtube.php:42` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:save_youtube_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_youtube_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `maxgalleria.php:1935` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/maxgalleria.php
+++ b/maxgalleria.php
@@ -1935 +1935 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($api_url);
```

### ⚫ SSRF — `maxgalleria.php:1947` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/maxgalleria.php
+++ b/maxgalleria.php
@@ -1947 +1947 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($thumb_url);
```

---

```
======================================
Round Summary

Target:          maxgalleria
Version:         6.5.3
Finding:         lfi via include/require
Status:          inconclusive_authgated
Candidates:      32  FalsePositives(x-verified): 2
Root Cause:      if ($_POST['bulk-action-select'] == 'include') {
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
