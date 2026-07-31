# Vulnerability Scan Report — `photo-gallery` v1.8.42

- Generated: 2026-07-31 12:28:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5c628f72d3530abc05c2773919b2b98f04d658b6e249ea68d8d9fc28a76df028`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 61 |

> Knowledge base has 66 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/views/AdminView.php:34` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/views/AdminView.php
+++ b/admin/views/AdminView.php
@@ -34 +34 @@
+    // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
     ?><div class="wrap<?php echo (isset($_GET['action']) ? ' wd-wrap-ajax' : ''); ?>">
```

### ⚪ XSS — `admin/views/Shortcode.php:57` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/Shortcode.php
+++ b/admin/views/Shortcode.php
@@ -57 +57 @@
+    // FIX: esc_html( $_GET['callback'] )   /* or esc_attr / wp_kses_post depending on context */
     <div class="<?php echo (isset($_GET['callback']) && $_GET['callback'] == 'wdg_cb_tw/bwg') ? 'bwg_tw-container' : '' ?>">
```

### ⚪ HEADER_INJECTION — `filemanager/UploadHandler.php:838` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/filemanager/UploadHandler.php
+++ b/filemanager/UploadHandler.php
@@ -838 +838 @@
+          // FIX: strip CR/LF and sanitize before header( $this )
           $this->header('Content-Disposition: attachment; filename="' . $file_name . '"');
```

### ⚪ HEADER_INJECTION — `filemanager/UploadHandler.php:845` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/filemanager/UploadHandler.php
+++ b/filemanager/UploadHandler.php
@@ -845 +845 @@
+          // FIX: strip CR/LF and sanitize before header( $this )
           $this->header('Content-Disposition: inline; filename="' . $file_name . '"');
```

### ⚪ PATH_TRAVERSAL — `filemanager/UploadHandler.php:1004` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/filemanager/UploadHandler.php
+++ b/filemanager/UploadHandler.php
@@ -1004 +1004 @@
+    // FIX: sanitize_file_name( basename( $success ) ) + base-dir containment check
     $success = is_file($file_path) && $file_name[0] !== '.' && unlink($file_path);
```

### ⚪ FILE_DELETE — `filemanager/UploadHandler.php:1004` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/filemanager/UploadHandler.php
+++ b/filemanager/UploadHandler.php
@@ -1004 +1004 @@
+    // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
     $success = is_file($file_path) && $file_name[0] !== '.' && unlink($file_path);
```

## Cross-verified false positives

### ⚫ LFI — `filemanager/UploadHandler.php:736` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/filemanager/UploadHandler.php
+++ b/filemanager/UploadHandler.php
@@ -736 +736 @@
+        // FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
         file_put_contents($file_path, fopen('php://input', 'r'), $append_file ? FILE_APPEND : 0);
```

### ⚫ PATH_TRAVERSAL — `filemanager/UploadHandler.php:736` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/filemanager/UploadHandler.php
+++ b/filemanager/UploadHandler.php
@@ -736 +736 @@
+        // FIX: sanitize_file_name( basename( $file_path ) ) + base-dir containment check
         file_put_contents($file_path, fopen('php://input', 'r'), $append_file ? FILE_APPEND : 0);
```

### ⚫ SSRF — `wd/includes/api.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/wd/includes/api.php
+++ b/wd/includes/api.php
@@ -38 +38 @@
+    // FIX: wp_http_validate_url( $response ) + host allowlist before the request
     $response = wp_remote_get("https://api.web-dorado.com/hash/" . $_SERVER['REMOTE_ADDR'] . "/" . $_SERVER['HTTP_HOST']);
```

### ⚫ SSRF — `booster/controller.php:521` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/booster/controller.php
+++ b/booster/controller.php
@@ -521 +521 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result = wp_remote_post( $url, $args );
```

### ⚫ SQLI — `admin/models/Galleries.php:597` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/models/Galleries.php
+++ b/admin/models/Galleries.php
@@ -597 +597 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $random_preview_image )   /* never interpolate raw */
         $random_preview_image = $wpdb->get_var($wpdb->prepare("SELECT random_preview_image FROM " . $wpdb->prefix . "bwg_gallery WHERE id='%d'", $id));
```

### ⚫ SQLI — `admin/models/Galleries.php:599` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/models/Galleries.php
+++ b/admin/models/Galleries.php
@@ -599 +599 @@
+          // FIX: $wpdb->prepare( "... WHERE col = %s", $random_preview_image )   /* never interpolate raw */
           $random_preview_image = $wpdb->get_var($wpdb->prepare("SELECT thumb_url FROM " . $wpdb->prefix . "bwg_image WHERE gallery_id='%d' ORDER BY `order`", $id));
```

### ⚫ XSS — `filemanager/view.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -77 +77 @@
+      // FIX: esc_html( $_REQUEST['dir'] )   /* or esc_attr / wp_kses_post depending on context */
       var dir = "<?php echo(isset($_REQUEST['dir']) ? str_replace(array('\\', '..'), '', WDWLibrary::validate_path(WDWLibrary::get('dir', '', 'sanitize_text_field', 'REQUEST'))) : ''); ?>";
```

### ⚫ XSS — `filemanager/view.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -78 +78 @@
+      // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
       var dirUrl = "<?php echo $this->controller->get_uploads_url() . (isset($_REQUEST['dir']) ? str_replace(array('\\', '..'), '',  WDWLibrary::validate_path(WDWLibrary::get('dir', '', 'sanitize_text_field', 'REQUEST'))) . '/' : ''); ?>";
```

### ⚫ XSS — `filemanager/view.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -79 +79 @@
+      // FIX: esc_html( $_REQUEST['callback'] )   /* or esc_attr / wp_kses_post depending on context */
       var callback = "<?php echo (isset($_REQUEST['callback']) ? WDWLibrary::get('callback','','esc_js','REQUEST') : ''); ?>";
```

### ⚫ XSS — `filemanager/view.php:275` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -275 +275 @@
+      // FIX: esc_html( $_REQUEST['callback'] )   /* or esc_attr / wp_kses_post depending on context */
       <input type="hidden" name="callback" value="<?php echo (isset($_REQUEST['callback']) ? WDWLibrary::get('callback','','esc_attr','REQUEST') : ''); ?>" />
```

### ⚫ XSS — `filemanager/view.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -279 +279 @@
+      // FIX: esc_html( $_REQUEST['dir'] )   /* or esc_attr / wp_kses_post depending on context */
       <input type="hidden" name="dir" value="<?php echo (isset($_REQUEST['dir']) ? str_replace(array('\\', '..'), '', WDWLibrary::get('dir', '', 'sanitize_text_field', 'REQUEST')) : ''); ?>" />
```

### ⚫ XSS — `frontend/views/view.php:462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -462 +462 @@
+      // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
       <div class="bwg_search_container_1" id="bwg_search_container_1_<?php echo esc_attr($current_view); ?>">
```

### ⚫ XSS — `frontend/views/view.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -463 +463 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         <div class="bwg_search_container_2" id="bwg_search_container_2_<?php echo esc_attr($current_view); ?>">
```

### ⚫ XSS — `frontend/views/view.php:466` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -466 +466 @@
+             // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
              <i title="<?php echo esc_html__('SEARCH...', 'photo-gallery'); ?>" class="bwg-icon-search bwg_search" onclick="bwg_ajax('<?php echo esc_attr($form_id); ?>', '<?php echo esc_attr($current_view); ?>', '<?php echo esc_html($cur_gal_id); ?>', <?php echo esc_html($album_gallery_id); ?>, '', '<?php echo esc_html($type); ?>', 1)"></i>
```

### ⚫ XSS — `frontend/views/view.php:468` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -468 +468 @@
+          // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
           <input id="bwg_search_input_<?php echo esc_attr($current_view); ?>" class="bwg_search_input" type="search" onkeypress="bwg_key_press(this); return bwg_check_search_input_enter(this, event);" name="bwg_search_<?php echo esc_attr($current_view); ?>" value="<?php echo esc_attr($bwg_search); ?>" placeholder="<?php echo esc_attr($placeholder); ?>" />
```

### ⚫ XSS — `frontend/views/view.php:470` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -470 +470 @@
+          // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
           <i title="<?php echo esc_html__('Reset', 'photo-gallery'); ?>" class="bwg-icon-times bwg_reset" onclick="bwg_clear_search_input('<?php echo esc_attr($current_view); ?>'); <?php echo esc_html($bwg_ajax_reset);?> "></i>
```

### ⚫ XSS — `frontend/views/view.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -472 +472 @@
+          // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
           <input id="bwg_images_count_<?php echo esc_attr($current_view); ?>" class="bwg_search_input" type="hidden" name="bwg_images_count_<?php echo esc_attr($current_view); ?>" value="<?php echo esc_attr($images_count); ?>">
```

### ⚫ XSS — `frontend/views/view.php:511` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -511 +511 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         <select id="bwg_order_<?php echo esc_attr($current_view); ?>" class="bwg_order bwg_order_<?php echo esc_attr($current_view); ?>" onchange="bwg_ajax('<?php echo esc_html($form_id); ?>', '<?php echo esc_html($current_view); ?>', '<?php echo esc_html($cur_gal_id); ?>', <?php echo esc_html($album_gallery_id); ?>, '', '<?php echo esc_html($type); ?>', 1, '', this.value)">
```

### ⚫ XSS — `frontend/views/view.php:611` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -611 +611 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         <div class="bwg_tags_container_<?php echo esc_attr($current_view); ?>" >
```

### ⚫ XSS — `frontend/views/view.php:626` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -626 +626 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         <div class="bwg_tags_container_<?php echo esc_attr($current_view); ?>">
```

### ⚫ XSS — `frontend/views/view.php:642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -642 +642 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" class="current_view" value="<?php echo esc_attr($current_view); ?>" />
```

### ⚫ XSS — `frontend/views/view.php:764` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -764 +764 @@
+      // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
       .bwg_image_browser#bwg_container1_<?php echo esc_attr($current_view); ?> #bwg_container2_<?php echo esc_attr($current_view); ?> .tablenav-pages_<?php echo esc_attr($current_view); ?> a {
```

### ⚫ XSS — `frontend/views/view.php:771` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -771 +771 @@
+      // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
       .bwg_image_browser  .pagination-links_<?php echo esc_attr($current_view); ?> {
```

### ⚫ XSS — `frontend/views/view.php:775` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -775 +775 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         .bwg_image_browser#bwg_container1_<?php echo esc_attr($current_view); ?> #bwg_container2_<?php echo esc_attr($current_view); ?> .tablenav-pages_<?php echo esc_attr($current_view); ?> a {
```

### ⚫ XSS — `frontend/views/view.php:813` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -813 +813 @@
+      // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
       <span class="bwg_nav_cont_<?php echo esc_attr($current_view); ?>">
```

### ⚫ XSS — `frontend/views/view.php:817` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -817 +817 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         <div class="tablenav-pages_<?php echo esc_attr($current_view); ?>">
```

### ⚫ XSS — `frontend/views/view.php:821` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -821 +821 @@
+            // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
             <span class="displaying-num_<?php echo esc_attr($current_view); ?>"><?php echo esc_html($count_items) . ' ' . esc_html__(' item(s)', 'photo-gallery'); ?></span>
```

### ⚫ XSS — `frontend/views/view.php:850` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -850 +850 @@
+            // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
             <span class="pagination-links_<?php echo esc_attr($current_view); ?> pagination-links" data-pages-count="<?php echo esc_attr($items_county); ?>">
```

### ⚫ XSS — `frontend/views/view.php:856` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -856 +856 @@
+									// FIX: esc_html( $page_number )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="number" class="bwg_current_page" name="bwg_current_page" value="<?php echo esc_attr($page_number); ?>" data-url-info="page_number_<?php echo esc_attr($current_view); ?>" onkeypress="return bwg_change_page_<?php echo esc_attr($current_view); ?>(event, this)" min="1" oninput="validity.valid||(value='')" />
```

### ⚫ XSS — `frontend/views/view.php:858` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -858 +858 @@
+										// FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
 										<span class="total-pages_<?php echo esc_attr($current_view); ?>">
```

### ⚫ XSS — `frontend/views/view.php:863` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -863 +863 @@
+                // FIX: esc_html( $next_page )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="bwg-a <?php echo esc_html($next_page) ?>" title="<?php echo esc_html__('Go to the next page', 'photo-gallery'); ?>" <?php echo (($enable_dynamic_url || $enable_seo) && $page_number + 1 <= $items_county) ? 'href="' . esc_url(add_query_arg(array( "page_number_" . $current_view => $page_number + 1 ), $_SERVER['REQUEST_URI'])) . '"' : ""; ?>><?php echo esc_html($next_button); ?></a>
```

### ⚫ XSS — `frontend/views/view.php:864` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -864 +864 @@
+                // FIX: esc_html( $last_page )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="bwg-a <?php echo esc_html($last_page) ?>" title="<?php echo esc_html__('Go to the last page', 'photo-gallery'); ?>" <?php echo (($enable_dynamic_url || $enable_seo) && $page_number < $items_county) ? 'href="' . esc_url(add_query_arg(array( "page_number_" . $current_view => $items_county ), $_SERVER['REQUEST_URI'])) . '"' : ""; ?>><?php echo esc_html($last_button); ?></a>
```

### ⚫ XSS — `frontend/views/view.php:876` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -876 +876 @@
+          // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
           <div id="bwg_load_<?php echo esc_attr($current_view); ?>" class="tablenav-pages_<?php echo esc_attr($current_view); ?>">
```

### ⚫ XSS — `frontend/views/view.php:877` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -877 +877 @@
+            // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
             <a class="bwg-a bwg_load_btn_<?php echo esc_attr($current_view); ?> bwg_load_btn" href="javascript:void(0);"><?php echo esc_html__('Load More...', 'photo-gallery'); ?></a>
```

### ⚫ XSS — `frontend/views/view.php:878` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -878 +878 @@
+            // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" id="bwg_load_more_<?php echo esc_attr($current_view); ?>" name="bwg_load_more_<?php echo esc_attr($current_view); ?>" value="on" />
```

### ⚫ XSS — `frontend/views/view.php:883` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -883 +883 @@
+          // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
           <script>jQuery('.bwg_nav_cont_<?php echo esc_attr($current_view); ?>').remove()</script>
```

### ⚫ XSS — `frontend/views/view.php:893` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -893 +893 @@
+              // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
               spider_page_<?php echo esc_attr($current_view); ?>('', <?php echo esc_html($page_number); ?>, 1, true);
```

### ⚫ XSS — `frontend/views/view.php:904` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -904 +904 @@
+          // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
           <script>jQuery('.bwg_nav_cont_<?php echo esc_attr($current_view); ?>').remove()</script>
```

### ⚫ XSS — `frontend/views/view.php:912` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -912 +912 @@
+      // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
       <input type="hidden" id="page_number_<?php echo esc_attr($current_view); ?>" name="page_number_<?php echo esc_attr($current_view); ?>" value="<?php echo esc_attr($page_number); ?>" />
```

### ⚫ XSS — `frontend/views/view.php:914` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -914 +914 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         if( jQuery('.bwg_nav_cont_<?php echo esc_attr($current_view); ?>').length > 1 ) {
```

### ⚫ XSS — `frontend/views/view.php:915` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -915 +915 @@
+          // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
           jQuery('.bwg_nav_cont_<?php echo esc_attr($current_view); ?>').first().remove()
```

### ⚫ XSS — `frontend/views/view.php:917` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -917 +917 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         function spider_page_<?php echo esc_attr($current_view); ?>(cur, x, y, load_more) {
```

### ⚫ XSS — `frontend/views/view.php:924` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -924 +924 @@
+          // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
           var items_county_<?php echo esc_attr($current_view); ?> = <?php echo esc_html($items_county); ?>;
```

### ⚫ XSS — `frontend/views/view.php:927` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -927 +927 @@
+              // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
               if (x >= items_county_<?php echo esc_attr($current_view); ?>) {
```

### ⚫ XSS — `frontend/views/view.php:928` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -928 +928 @@
+                // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
                 document.getElementById('page_number_<?php echo esc_attr($current_view); ?>').value = items_county_<?php echo esc_attr($current_view); ?>;
```

### ⚫ XSS — `frontend/views/view.php:931` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -931 +931 @@
+                // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
                 document.getElementById('page_number_<?php echo esc_attr($current_view); ?>').value = x + 1;
```

### ⚫ XSS — `frontend/views/view.php:935` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -935 +935 @@
+              // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
               document.getElementById('page_number_<?php echo esc_attr($current_view); ?>').value = items_county_<?php echo esc_attr($current_view); ?>;
```

### ⚫ XSS — `frontend/views/view.php:939` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -939 +939 @@
+                // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
                 document.getElementById('page_number_<?php echo esc_attr($current_view); ?>').value = 1;
```

### ⚫ XSS — `frontend/views/view.php:942` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -942 +942 @@
+                // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
                 document.getElementById('page_number_<?php echo esc_attr($current_view); ?>').value = x - 1;
```

### ⚫ XSS — `frontend/views/view.php:946` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -946 +946 @@
+              // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
               document.getElementById('page_number_<?php echo esc_attr($current_view); ?>').value = 1;
```

### ⚫ XSS — `frontend/views/view.php:949` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -949 +949 @@
+              // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
               document.getElementById('page_number_<?php echo esc_attr($current_view); ?>').value = x;
```

### ⚫ XSS — `frontend/views/view.php:952` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -952 +952 @@
+              // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
               document.getElementById('page_number_<?php echo esc_attr($current_view); ?>').value = 1;
```

### ⚫ XSS — `frontend/views/view.php:954` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -954 +954 @@
+          // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
           bwg_ajax('<?php echo esc_html($form_id); ?>', '<?php echo esc_attr($current_view); ?>', '<?php echo esc_html($id); ?>', '<?php echo esc_html($album_gallery_id); ?>', '', '<?php echo esc_html($type); ?>', 0, '', '', load_more, '', <?php echo esc_html($scroll_to_top); ?>);
```

### ⚫ XSS — `frontend/views/view.php:959` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -959 +959 @@
+              // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
               spider_page_<?php echo esc_attr($current_view); ?>(this, <?php echo esc_html($page_number); ?>, -2, 'numeric');
```

### ⚫ XSS — `frontend/views/view.php:963` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -963 +963 @@
+              // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
               spider_page_<?php echo esc_attr($current_view); ?>(this, <?php echo esc_html($page_number); ?>, -1, 'numeric');
```

### ⚫ XSS — `frontend/views/view.php:967` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -967 +967 @@
+              // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
               spider_page_<?php echo esc_attr($current_view); ?>(this, <?php echo esc_html($page_number); ?>, 1, 'numeric');
```

### ⚫ XSS — `frontend/views/view.php:971` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -971 +971 @@
+              // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
               spider_page_<?php echo esc_attr($current_view); ?>(this, <?php echo esc_html($page_number); ?>, 2, 'numeric');
```

### ⚫ XSS — `frontend/views/view.php:977` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -977 +977 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         function bwg_change_page_<?php echo esc_attr($current_view); ?>( e, that ) {
```

### ⚫ XSS — `frontend/views/view.php:986` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -986 +986 @@
+							// FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
 							spider_page_<?php echo esc_attr($current_view); ?>(this, to_page, 0, 'numeric');
```

### ⚫ XSS — `frontend/views/view.php:1007` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -1007 +1007 @@
+        // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
         jQuery('.bwg_load_btn_<?php echo esc_attr($current_view); ?>').on('click', function () {
```

### ⚫ XSS — `frontend/views/view.php:1008` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/frontend/views/view.php
+++ b/frontend/views/view.php
@@ -1008 +1008 @@
+            // FIX: esc_html( $current_view )   /* or esc_attr / wp_kses_post depending on context */
             spider_page_<?php echo esc_attr($current_view); ?>(this, <?php echo esc_html($page_number); ?>, 1, true);
```

---

```
======================================
Round Summary

Target:          photo-gallery
Version:         1.8.42
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 61
Root Cause:      ?><div class="wrap<?php echo (isset($_GET['action']) ? ' wd-wrap-ajax' : ''); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
