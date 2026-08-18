# Vulnerability Scan Report — `masvideos` v1.3.4

- Generated: 2026-08-18 04:09:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `47a3cc3ffa4097eb9b41ca46c2b96e5a28b7274e444a639c81eaf8a245fa6e4c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 21 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 10 |
| ⚫ likely_false_positive | 17 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/admin/importers/class-masvideos-movie-csv-importer-controller.php:326` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/admin/importers/class-masvideos-movie-csv-importer-controller.php
+++ b/includes/admin/importers/class-masvideos-movie-csv-importer-controller.php
@@ -326 +326 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$upload    = wp_handle_upload( $import, $overrides );
```

### 🟠 FILE_UPLOAD — `includes/admin/importers/class-masvideos-person-csv-importer-controller.php:326` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/admin/importers/class-masvideos-person-csv-importer-controller.php
+++ b/includes/admin/importers/class-masvideos-person-csv-importer-controller.php
@@ -326 +326 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $upload    = wp_handle_upload( $import, $overrides );
```

### 🟠 FILE_UPLOAD — `includes/admin/importers/class-masvideos-tv-show-csv-importer-controller.php:326` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/admin/importers/class-masvideos-tv-show-csv-importer-controller.php
+++ b/includes/admin/importers/class-masvideos-tv-show-csv-importer-controller.php
@@ -326 +326 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $upload    = wp_handle_upload( $import, $overrides );
```

### 🟠 FILE_UPLOAD — `includes/admin/importers/class-masvideos-video-csv-importer-controller.php:326` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/admin/importers/class-masvideos-video-csv-importer-controller.php
+++ b/includes/admin/importers/class-masvideos-video-csv-importer-controller.php
@@ -326 +326 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $upload    = wp_handle_upload( $import, $overrides );
```

### 🟡 XSS — `includes/masvideos-template-functions.php:153` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/masvideos-template-functions.php
+++ b/includes/masvideos-template-functions.php
@@ -153 +153 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html; // WPCS: XSS ok.
```

### 🟢 FILE_UPLOAD — `includes/admin/importers/class-masvideos-movie-csv-importer-controller.php:343` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/includes/admin/importers/class-masvideos-movie-csv-importer-controller.php
+++ b/includes/admin/importers/class-masvideos-movie-csv-importer-controller.php
@@ -343 +343 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $id = wp_insert_attachment( $object, $upload['file'] );
```

### 🟢 FILE_UPLOAD — `includes/admin/importers/class-masvideos-person-csv-importer-controller.php:343` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/includes/admin/importers/class-masvideos-person-csv-importer-controller.php
+++ b/includes/admin/importers/class-masvideos-person-csv-importer-controller.php
@@ -343 +343 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $id = wp_insert_attachment( $object, $upload['file'] );
```

### 🟢 FILE_UPLOAD — `includes/admin/importers/class-masvideos-tv-show-csv-importer-controller.php:343` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/includes/admin/importers/class-masvideos-tv-show-csv-importer-controller.php
+++ b/includes/admin/importers/class-masvideos-tv-show-csv-importer-controller.php
@@ -343 +343 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $id = wp_insert_attachment( $object, $upload['file'] );
```

### 🟢 FILE_UPLOAD — `includes/admin/importers/class-masvideos-video-csv-importer-controller.php:343` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/includes/admin/importers/class-masvideos-video-csv-importer-controller.php
+++ b/includes/admin/importers/class-masvideos-video-csv-importer-controller.php
@@ -343 +343 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $id = wp_insert_attachment( $object, $upload['file'] );
```

### 🟢 SQLI — `includes/masvideos-attribute-functions.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $post_type)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/masvideos-attribute-functions.php
+++ b/includes/masvideos-attribute-functions.php
@@ -63 +63 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $attribute_taxonomies )   /* never interpolate raw */
 $attribute_taxonomies = $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}masvideos_attribute_taxonomies WHERE {$where} ORDER BY attribute_name ASC;" );
```

### 🔵 LFI — `includes/class-masvideos-ajax.php:284` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-masvideos-ajax.php
+++ b/includes/class-masvideos-ajax.php
@@ -284 +284 @@
+        // FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
         if ( ! empty( $_GET['include'] ) ) {
```

### 🔵 LFI — `includes/class-masvideos-ajax.php:285` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-masvideos-ajax.php
+++ b/includes/class-masvideos-ajax.php
@@ -285 +285 @@
+            // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
             $ids = array_intersect( $ids, (array) $_GET['include'] );
```

### 🔵 LFI — `includes/class-masvideos-ajax.php:520` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-masvideos-ajax.php
+++ b/includes/class-masvideos-ajax.php
@@ -520 +520 @@
+        // FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
         if ( ! empty( $_GET['include'] ) ) {
```

### 🔵 LFI — `includes/class-masvideos-ajax.php:521` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-masvideos-ajax.php
+++ b/includes/class-masvideos-ajax.php
@@ -521 +521 @@
+            // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
             $ids = array_intersect( $ids, (array) $_GET['include'] );
```

### 🔵 LFI — `includes/class-masvideos-ajax.php:925` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-masvideos-ajax.php
+++ b/includes/class-masvideos-ajax.php
@@ -925 +925 @@
+        // FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
         if ( ! empty( $_GET['include'] ) ) {
```

### 🔵 LFI — `includes/class-masvideos-ajax.php:926` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-masvideos-ajax.php
+++ b/includes/class-masvideos-ajax.php
@@ -926 +926 @@
+            // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
             $ids = array_intersect( $ids, (array) $_GET['include'] );
```

### 🔵 LFI — `includes/class-masvideos-ajax.php:1325` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-masvideos-ajax.php
+++ b/includes/class-masvideos-ajax.php
@@ -1325 +1325 @@
+        // FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
         if ( ! empty( $_GET['include'] ) ) {
```

### 🔵 LFI — `includes/class-masvideos-ajax.php:1326` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-masvideos-ajax.php
+++ b/includes/class-masvideos-ajax.php
@@ -1326 +1326 @@
+            // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
             $ids = array_intersect( $ids, (array) $_GET['include'] );
```

### 🔵 LFI — `includes/class-masvideos-ajax.php:1484` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-masvideos-ajax.php
+++ b/includes/class-masvideos-ajax.php
@@ -1484 +1484 @@
+        // FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
         if ( ! empty( $_GET['include'] ) ) {
```

### 🔵 LFI — `includes/class-masvideos-ajax.php:1485` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-masvideos-ajax.php
+++ b/includes/class-masvideos-ajax.php
@@ -1485 +1485 @@
+            // FIX: use an allowlist; validate_file($ids) and restrict to a known base dir
             $ids = array_intersect( $ids, (array) $_GET['include'] );
```

### 🔶 SQL_INJECTION — `includes/masvideos-attribute-functions.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $attribute_taxonomies reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/admin/importers/class-masvideos-movie-csv-importer-controller.php:308` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in handle_upload (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-masvideos-cache-helper.php:103` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/masvideos-episode-template-functions.php:153` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=masvideos_episode_columns, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/masvideos-episode-template-functions.php:156` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=masvideos_episode_columns, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/masvideos-movie-template-functions.php:153` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=masvideos_movie_columns, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/masvideos-movie-template-functions.php:156` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=masvideos_movie_columns, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/masvideos-person-template-functions.php:153` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=masvideos_person_columns, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/masvideos-person-template-functions.php:156` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=masvideos_person_columns, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/masvideos-tv-show-template-functions.php:153` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=masvideos_tv_show_columns, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/masvideos-tv-show-template-functions.php:156` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=masvideos_tv_show_columns, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/masvideos-video-template-functions.php:153` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=masvideos_video_columns, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/masvideos-video-template-functions.php:156` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=masvideos_video_columns, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/shortcodes/class-masvideos-shortcode-episodes.php:526` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/shortcodes/class-masvideos-shortcode-movie-playlists.php:280` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/shortcodes/class-masvideos-shortcode-movies.php:526` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/shortcodes/class-masvideos-shortcode-tv-show-playlists.php:280` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/shortcodes/class-masvideos-shortcode-tv-shows.php:526` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/shortcodes/class-masvideos-shortcode-video-playlists.php:280` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/shortcodes/class-masvideos-shortcode-videos.php:527` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/masvideos-user-functions.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in masvideos_set_user_auth_cookie - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/class-masvideos-admin-attributes.php:202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-masvideos-admin-attributes.php
+++ b/includes/admin/class-masvideos-admin-attributes.php
@@ -202 +202 @@
+                    // FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
                     <form action="edit.php?post_type=<?php echo esc_attr( $post_type ); ?>&amp;page=<?php echo esc_attr( $post_type ); ?>_attributes&amp;edit=<?php echo absint( $edit ); ?>" method="post">
```

### ⚫ XSS — `includes/admin/class-masvideos-admin-attributes.php:286` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-masvideos-admin-attributes.php
+++ b/includes/admin/class-masvideos-admin-attributes.php
@@ -286 +286 @@
+                        // FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
                         <input name="post_type" id="post_type" type="hidden" value="<?php echo esc_attr( $post_type ); ?>" />
```

### ⚫ XSS — `includes/admin/class-masvideos-admin-attributes.php:329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-masvideos-admin-attributes.php
+++ b/includes/admin/class-masvideos-admin-attributes.php
@@ -329 +329 @@
+                                                    // FIX: esc_html( $tax )   /* or esc_attr / wp_kses_post depending on context */
                                                     <strong><a href="edit-tags.php?taxonomy=<?php echo esc_html( masvideos_attribute_taxonomy_name( $tax->post_type, $tax->attribute_name ) ); ?>&amp;post_type=<?php echo esc_attr( $post_type ); ?>"><?php echo esc_html( $tax->attribute_label ); ?></a></strong>
```

### ⚫ XSS — `includes/admin/class-masvideos-admin-attributes.php:392` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-masvideos-admin-attributes.php
+++ b/includes/admin/class-masvideos-admin-attributes.php
@@ -392 +392 @@
+                                                    // FIX: esc_html( $tax )   /* or esc_attr / wp_kses_post depending on context */
                                                     <br /><a href="edit-tags.php?taxonomy=<?php echo esc_html( masvideos_attribute_taxonomy_name( $tax->post_type, $tax->attribute_name ) ); ?>&amp;post_type=<?php echo esc_attr( $post_type ); ?>" class="configure-terms"><?php esc_html_e( 'Configure terms', 'masvideos' ); ?></a>
```

### ⚫ XSS — `includes/admin/class-masvideos-admin-attributes.php:415` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-masvideos-admin-attributes.php
+++ b/includes/admin/class-masvideos-admin-attributes.php
@@ -415 +415 @@
+                                // FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
                                 <form action="edit.php?post_type=<?php echo esc_attr( $post_type ); ?>&amp;page=<?php echo esc_attr( $post_type ); ?>_attributes" method="post">
```

### ⚫ XSS — `includes/admin/class-masvideos-admin-attributes.php:482` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-masvideos-admin-attributes.php
+++ b/includes/admin/class-masvideos-admin-attributes.php
@@ -482 +482 @@
+                                    // FIX: esc_html( $post_type )   /* or esc_attr / wp_kses_post depending on context */
                                     <input name="post_type" id="post_type" type="hidden" value="<?php echo esc_attr( $post_type ); ?>" />
```

### ⚫ XSS — `includes/admin/class-masvideos-admin-permalink-settings.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-masvideos-admin-permalink-settings.php
+++ b/includes/admin/class-masvideos-admin-permalink-settings.php
@@ -263 +263 @@
+					// FIX: esc_html( $movie_base )   /* or esc_attr / wp_kses_post depending on context */
 					<td><code class="default-example"><?php echo esc_html( home_url() ); ?>/?movie=sample-movie</code> <code class="non-default-example"><?php echo esc_html( home_url() ); ?>/<?php echo esc_html( $movie_base ); ?>/sample-movie/</code></td>
```

### ⚫ XSS — `includes/admin/class-masvideos-admin-permalink-settings.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-masvideos-admin-permalink-settings.php
+++ b/includes/admin/class-masvideos-admin-permalink-settings.php
@@ -328 +328 @@
+					// FIX: esc_html( $video_base )   /* or esc_attr / wp_kses_post depending on context */
 					<td><code class="default-example"><?php echo esc_html( home_url() ); ?>/?video=sample-video</code> <code class="non-default-example"><?php echo esc_html( home_url() ); ?>/<?php echo esc_html( $video_base ); ?>/sample-video/</code></td>
```

### ⚫ XSS — `includes/admin/class-masvideos-admin-permalink-settings.php:393` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-masvideos-admin-permalink-settings.php
+++ b/includes/admin/class-masvideos-admin-permalink-settings.php
@@ -393 +393 @@
+					// FIX: esc_html( $tv_show_base )   /* or esc_attr / wp_kses_post depending on context */
 					<td><code class="default-example"><?php echo esc_html( home_url() ); ?>/?tv_show=sample-tv-show</code> <code class="non-default-example"><?php echo esc_html( home_url() ); ?>/<?php echo esc_html( $tv_show_base ); ?>/sample-tv-show/</code></td>
```

### ⚫ XSS — `includes/admin/class-masvideos-admin-permalink-settings.php:483` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-masvideos-admin-permalink-settings.php
+++ b/includes/admin/class-masvideos-admin-permalink-settings.php
@@ -483 +483 @@
+					// FIX: esc_html( $person_base )   /* or esc_attr / wp_kses_post depending on context */
 					<td><code class="default-example"><?php echo esc_html( home_url() ); ?>/?person=sample-person</code> <code class="non-default-example"><?php echo esc_html( home_url() ); ?>/<?php echo esc_html( $person_base ); ?>/sample-person/</code></td>
```

### ⚫ XSS — `includes/masvideos-movie-template-functions.php:416` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/masvideos-movie-template-functions.php
+++ b/includes/masvideos-movie-template-functions.php
@@ -416 +416 @@
+                    // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="<?php echo esc_attr( $id ); ?>" <?php selected( $orderby, $id ); ?>><?php echo esc_html( $name ); ?></option>
```

### ⚫ XSS — `includes/masvideos-person-template-functions.php:415` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/masvideos-person-template-functions.php
+++ b/includes/masvideos-person-template-functions.php
@@ -415 +415 @@
+                    // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="<?php echo esc_attr( $id ); ?>" <?php selected( $orderby, $id ); ?>><?php echo esc_html( $name ); ?></option>
```

### ⚫ XSS — `includes/masvideos-tv-show-template-functions.php:417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/masvideos-tv-show-template-functions.php
+++ b/includes/masvideos-tv-show-template-functions.php
@@ -417 +417 @@
+                    // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="<?php echo esc_attr( $id ); ?>" <?php selected( $orderby, $id ); ?>><?php echo esc_html( $name ); ?></option>
```

### ⚫ XSS — `includes/masvideos-video-template-functions.php:415` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/masvideos-video-template-functions.php
+++ b/includes/masvideos-video-template-functions.php
@@ -415 +415 @@
+                    // FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="<?php echo esc_attr( $id ); ?>" <?php selected( $orderby, $id ); ?>><?php echo esc_html( $name ); ?></option>
```

### ⚫ XSS — `templates/myaccount/form-login.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -34 +34 @@
+                // FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" class="masvideos-Input masvideos-Input--text input-text" name="username" id="username" autocomplete="username" value="<?php echo ( ! empty( $_POST['username'] ) ) ? esc_attr( wp_unslash( $_POST['username'] ) ) : ''; ?>" /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `templates/myaccount/form-register.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-register.php
+++ b/templates/myaccount/form-register.php
@@ -38 +38 @@
+                    // FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" class="masvideos-Input masvideos-Input--text input-text" name="username" id="reg_username" autocomplete="username" value="<?php echo ( ! empty( $_POST['username'] ) ) ? esc_attr( wp_unslash( $_POST['username'] ) ) : ''; ?>" /><?php // @codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `templates/myaccount/form-register.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-register.php
+++ b/templates/myaccount/form-register.php
@@ -45 +45 @@
+                // FIX: esc_html( $_POST['email'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="email" class="masvideos-Input masvideos-Input--text input-text" name="email" id="reg_email" autocomplete="email" value="<?php echo ( ! empty( $_POST['email'] ) ) ? esc_attr( wp_unslash( $_POST['email'] ) ) : ''; ?>" /><?php // @codingStandardsIgnoreLine ?>
```

---

```
======================================
Round Summary

Target:          masvideos
Version:         1.3.4
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      41  FalsePositives(x-verified): 17
Root Cause:      $upload    = wp_handle_upload( $import, $overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
