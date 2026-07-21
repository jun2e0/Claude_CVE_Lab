# Vulnerability Scan Report — `contest-gallery` v30.0.6

- Generated: 2026-07-17 13:55:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `34efbfb95d7423c132d25d9c2220bd2e2203f21d2fffe293040f325b3481b42d`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 15 |
| 🟡 likely_true_positive_semgrep | 129 |
| 🔵 inconclusive_authgated | 7 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 51 |
| ⚫ likely_false_positive | 24 |

## Findings (candidates / confirmed)

### 🟠 LFI — `functions/ecommerce/backend/gallery/cg-create-watermarked-image-and-return-attach-id.php:6` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches file_get_contents with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-create-watermarked-image-and-return-attach-id.php
+++ b/functions/ecommerce/backend/gallery/cg-create-watermarked-image-and-return-attach-id.php
@@ -6 +6 @@
+        // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
         $content = file_get_contents($_POST['base64WatermarkedImageNew']);
```

### 🟠 LFI — `v10/v10-admin/gallery-transfer/gallery-transfer.php:1118` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches fopen with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery-transfer/gallery-transfer.php
+++ b/v10/v10-admin/gallery-transfer/gallery-transfer.php
@@ -1118 +1118 @@
+		// FIX: use an allowlist; validate_file($source) and restrict to a known base dir
 		$source = fopen($tmp_name,'rb');
```

### 🟠 LFI — `v10/v10-admin/gallery/change-gallery/1_content-fb-like.php:13` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches fopen with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/change-gallery/1_content-fb-like.php
+++ b/v10/v10-admin/gallery/change-gallery/1_content-fb-like.php
@@ -13 +13 @@
+                // FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
                 $handle = fopen($fbcontent[$imageId]['baseUrlForFacebook'], "r");
```

### 🟠 LFI — `v10/v10-admin/gallery/change-gallery/1_content-fb-like.php:70` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches fopen with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/change-gallery/1_content-fb-like.php
+++ b/v10/v10-admin/gallery/change-gallery/1_content-fb-like.php
@@ -70 +70 @@
+                    // FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
                     $fp = fopen($fbcontent[$imageId]['baseUrlForFacebook'], 'w');
```

### 🟠 SQLI — `v10/v10-admin/votes/show-votes.php:28` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -28 +28 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $imageData )   /* never interpolate raw */
 $imageData = $wpdb->get_row("SELECT * FROM $tablename WHERE id = '$imageId'");
```

### 🟠 SQLI — `v10/v10-admin/votes/show-votes.php:33` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -33 +33 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $categories )   /* never interpolate raw */
 $categories = $wpdb->get_results( "SELECT * FROM $tablename_categories WHERE GalleryID = '$GalleryID' ORDER BY Field_Order DESC");
```

### 🟠 SQLI — `v10/v10-admin/votes/show-votes.php:56` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -56 +56 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $generalOptions )   /* never interpolate raw */
 $generalOptions = $wpdb->get_row("SELECT * FROM $tablename_options WHERE id = '$GalleryID'");
```

### 🟠 SQLI — `v10/v10-admin/votes/show-votes.php:66` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -66 +66 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $proOptions )   /* never interpolate raw */
 $proOptions = $wpdb->get_row("SELECT * FROM $tablename_pro_options WHERE GalleryID = '$GalleryID'");
```

### 🟠 SQLI — `v10/v10-admin/votes/show-votes.php:72` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -72 +72 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $imageData )   /* never interpolate raw */
     $imageData = $wpdb->get_row("SELECT * FROM $tablename WHERE id = '$imageId'"); // weil sich erneuert hat hier nochmal einfügen
```

### 🟠 SQLI — `v10/v10-admin/votes/show-votes.php:95` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -95 +95 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $votingData )   /* never interpolate raw */
 $votingData = $wpdb->get_results("SELECT * FROM $tablename_ip WHERE pid = '$imageId' AND (RatingS = 1$multipleRatingQueryString)  ORDER BY id DESC LIMIT $start, 50");
```

### 🟠 SQLI — `v10/v10-admin/votes/show-votes.php:97` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches wpdb->get_var with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -97 +97 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $votingDataLength )   /* never interpolate raw */
 $votingDataLength = $wpdb->get_var("SELECT COUNT(*) FROM $tablename_ip WHERE pid = '$imageId' AND (RatingS = 1$multipleRatingQueryString)");
```

### 🟠 XSS — `v10/v10-admin/votes/show-votes.php:306` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -306 +306 @@
+// FIX: esc_html( $imageId )   /* or esc_attr / wp_kses_post depending on context */
 echo "<form  data-cg-submit-message='Votes corrected'  action='?page=".cg_get_version()."/index.php&show_votes=true&show_votes=true&image_id=$imageId&option_id=$GalleryID' method=\"post\" class=\"cg_load_backend_submit\">";
```

### 🟠 XSS — `v10/v10-admin/votes/show-votes.php:350` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -350 +350 @@
+	            // FIX: esc_html( $imageId )   /* or esc_attr / wp_kses_post depending on context */
 	            echo '<div class="cg_backend_image cg_backend_image_twt"  id="cg_backend_image_twt'.$imageId.'"></div>';
```

### 🟠 XSS — `v10/v10-admin/votes/show-votes.php:362` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -362 +362 @@
+	            // FIX: esc_html( $imageId )   /* or esc_attr / wp_kses_post depending on context */
 	            echo '<div class="cg_backend_image cg_backend_image_tkt"  id="cg_backend_image_tkt'.$imageId.'"></div>';
```

### 🟠 XSS — `v10/v10-admin/votes/show-votes.php:395` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -395 +395 @@
+            // FIX: esc_html( $GalleryID )   /* or esc_attr / wp_kses_post depending on context */
             echo "<span style='display:table;'><strong>Added by:</strong></span><a style=\"display:flex;margin-top:5px;\" class=\"cg_image_action_href cg_load_backend_link\" href='?page=".cg_get_version()."/index.php&users_management=true&option_id=$GalleryID&wp_user_id=".$WpUserId."'><span class=\"cg_image_action_span\" >".$user_login."</span></a>";
```

### 🟡 DESERIALIZE — `ajax/ajax-functions-backend.php:174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-backend.php
+++ b/ajax/ajax-functions-backend.php
@@ -174 +174 @@
+// FIX: json_decode($MultipleFiles) OR unserialize($MultipleFiles, ['allowed_classes' => false])
 $MultipleFiles = unserialize($realIdRow->MultipleFiles);
```

### 🟡 DESERIALIZE — `ajax/ajax-functions-backend.php:277` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-backend.php
+++ b/ajax/ajax-functions-backend.php
@@ -277 +277 @@
+// FIX: json_decode($MultipleFiles) OR unserialize($MultipleFiles, ['allowed_classes' => false])
 $MultipleFiles = unserialize($realIdRow->MultipleFiles);
```

### 🟡 DESERIALIZE — `ajax/ajax-functions-backend.php:286` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-backend.php
+++ b/ajax/ajax-functions-backend.php
@@ -286 +286 @@
+// FIX: json_decode($MultipleFiles) OR unserialize($MultipleFiles, ['allowed_classes' => false])
 $MultipleFiles = unserialize($realIdRow->MultipleFiles);
```

### 🟡 LFI — `ajax/ajax-functions-frontend.php:121` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-frontend.php
+++ b/ajax/ajax-functions-frontend.php
@@ -121 +121 @@
+// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 $options = json_decode(file_get_contents($optionsFile),true);
```

### 🟡 LFI — `ajax/ajax-functions-frontend.php:623` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-frontend.php
+++ b/ajax/ajax-functions-frontend.php
@@ -623 +623 @@
+// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 $options = json_decode(file_get_contents($optionsFile), true);
```

### 🟡 LFI — `ajax/ajax-functions-frontend.php:1274` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-frontend.php
+++ b/ajax/ajax-functions-frontend.php
@@ -1274 +1274 @@
+// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 $options = json_decode(file_get_contents($optionsFile), true);
```

### 🟡 LFI — `ajax/ajax-functions-frontend.php:1287` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-frontend.php
+++ b/ajax/ajax-functions-frontend.php
@@ -1287 +1287 @@
+// FIX: use an allowlist; validate_file($categoriesFullData) and restrict to a known base dir
 $categoriesFullData = json_decode(file_get_contents($categoriesFile), true);
```

### 🟡 LFI — `ajax/ajax-functions-frontend.php:1295` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-frontend.php
+++ b/ajax/ajax-functions-frontend.php
@@ -1295 +1295 @@
+// FIX: use an allowlist; validate_file($formUploadFullData) and restrict to a known base dir
 $formUploadFullData = json_decode(file_get_contents($formUploadFile), true);
```

### 🟡 LFI — `ajax/ajax-functions-frontend.php:1361` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-frontend.php
+++ b/ajax/ajax-functions-frontend.php
@@ -1361 +1361 @@
+// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 $fh = fopen($final, 'rb');
```

### 🟡 XSS — `ajax/ajax-functions-frontend.php:1441` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-frontend.php
+++ b/ajax/ajax-functions-frontend.php
@@ -1441 +1441 @@
+// FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
 echo $json;
```

### 🟡 LFI — `functions/backend/gallery/cg-entry-watermark.php:2198` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/backend/gallery/cg-entry-watermark.php
+++ b/functions/backend/gallery/cg-entry-watermark.php
@@ -2198 +2198 @@
+// FIX: use an allowlist; validate_file($source['path']) and restrict to a known base dir
 readfile($source['path']);
```

### 🟡 DESERIALIZE — `functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php:20` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php
+++ b/functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php
@@ -20 +20 @@
+// FIX: json_decode($WpUploadFilesPostMeta) OR unserialize($WpUploadFilesPostMeta, ['allowed_classes' => false])
 $WpUploadFilesPostMeta = unserialize($wpdb->get_var("SELECT WpUploadFilesPostMeta FROM $tablename_ecommerce_entries WHERE pid = '$realId'"));
```

### 🟡 DESERIALIZE — `functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php:21` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php
+++ b/functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php
@@ -21 +21 @@
+// FIX: json_decode($WpUploadFilesPosts) OR unserialize($WpUploadFilesPosts, ['allowed_classes' => false])
 $WpUploadFilesPosts = unserialize($wpdb->get_var("SELECT WpUploadFilesPosts FROM $tablename_ecommerce_entries WHERE pid = '$realId'"));
```

### 🟡 LFI — `functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php:54` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php
+++ b/functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php
@@ -54 +54 @@
+// FIX: use an allowlist; validate_file($strFile) and restrict to a known base dir
 $strFile = file_get_contents($zipFile);
```

### 🟡 LFI — `functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php:76` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php
+++ b/functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php
@@ -76 +76 @@
+// FIX: use an allowlist; validate_file($zipFile) and restrict to a known base dir
 readfile($zipFile);
```

### 🟡 LFI — `functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php:109` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php
+++ b/functions/ecommerce/backend/gallery/cg-download-file-ecommerce-sale-folder.php
@@ -109 +109 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile($path);
```

### 🟡 LFI — `functions/ecommerce/backend/gallery/cg-download-keys-ecommerce-entry.php:52` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-download-keys-ecommerce-entry.php
+++ b/functions/ecommerce/backend/gallery/cg-download-keys-ecommerce-entry.php
@@ -52 +52 @@
+// FIX: use an allowlist; validate_file($baseName) and restrict to a known base dir
 readfile($baseName);
```

### 🟡 DESERIALIZE — `functions/ecommerce/backend/gallery/cg-ecommerce-export-orders.php:177` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-export-orders.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-export-orders.php
@@ -177 +177 @@
+// FIX: json_decode($LogForDatabase) OR unserialize($LogForDatabase, ['allowed_classes' => false])
 $LogForDatabase =  unserialize($saleOrder->LogForDatabase);
```

### 🟡 DESERIALIZE — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php:211` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
@@ -211 +211 @@
+// FIX: json_decode($sqlObjectFileEcommerceEntry) OR unserialize($sqlObjectFileEcommerceEntry, ['allowed_classes' => false])
 $sqlObjectFileEcommerceEntry->WpUploadFilesForSale = unserialize($sqlObjectFileEcommerceEntry->WpUploadFilesForSale);
```

### 🟡 LFI — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php:298` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
@@ -298 +298 @@
+// FIX: use an allowlist; validate_file($imageJson) and restrict to a known base dir
 $imageJson = json_decode(file_get_contents($imageJsonPath),true);
```

### 🟡 LFI — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-deactivate.php:44` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-deactivate.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-deactivate.php
@@ -44 +44 @@
+// FIX: use an allowlist; validate_file($imageJson) and restrict to a known base dir
 $imageJson = json_decode(file_get_contents($imageJsonPath),true);
```

### 🟡 LFI — `functions/general/option/cg-reset-to-normal-version-options-if-required.php:116` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/general/option/cg-reset-to-normal-version-options-if-required.php
+++ b/functions/general/option/cg-reset-to-normal-version-options-if-required.php
@@ -116 +116 @@
+// FIX: use an allowlist; validate_file($cgOptionsFileArray) and restrict to a known base dir
 $cgOptionsFileArray = json_decode(file_get_contents($cgOptionsFile),true);
```

### 🟡 SQLI — `functions/general/option/cg-reset-to-normal-version-options-if-required.php:173` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/general/option/cg-reset-to-normal-version-options-if-required.php
+++ b/functions/general/option/cg-reset-to-normal-version-options-if-required.php
@@ -173 +173 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($hideActiveNotProFieldsQuery);
```

### 🟡 SQLI — `functions/general/option/cg-reset-to-normal-version-options-if-required.php:177` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/general/option/cg-reset-to-normal-version-options-if-required.php
+++ b/functions/general/option/cg-reset-to-normal-version-options-if-required.php
@@ -177 +177 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($hideActiveNotProFieldsQuery);
```

### 🟡 LFI — `functions/general/option/cg-reset-to-normal-version-options-if-required.php:195` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/general/option/cg-reset-to-normal-version-options-if-required.php
+++ b/functions/general/option/cg-reset-to-normal-version-options-if-required.php
@@ -195 +195 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($htmlFile, 'r');
```

### 🟡 LFI — `functions/general/option/cg-reset-to-normal-version-options-if-required.php:203` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/general/option/cg-reset-to-normal-version-options-if-required.php
+++ b/functions/general/option/cg-reset-to-normal-version-options-if-required.php
@@ -203 +203 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($htmlFile, 'w');
```

### 🟡 XSS — `index-hash-backend.php:12` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index-hash-backend.php
+++ b/index-hash-backend.php
@@ -12 +12 @@
+// FIX: esc_html( $cgBackendHashPosted )   /* or esc_attr / wp_kses_post depending on context */
 echo "<input type='hidden' name='cgBackendHashPosted' id='cgBackendHashPosted' value='$cgBackendHashPosted'>";
```

### 🟡 LFI — `index.php:885` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -885 +885 @@
+// FIX: use an allowlist; validate_file($fileUrl) and restrict to a known base dir
 readfile($fileUrl);
```

### 🟡 LFI — `index.php:931` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -931 +931 @@
+// FIX: use an allowlist; validate_file($fileUrl) and restrict to a known base dir
 readfile($fileUrl);
```

### 🟡 DESERIALIZE — `index.php:976` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -976 +976 @@
+// FIX: json_decode($WpUploadFilesForSale) OR unserialize($WpUploadFilesForSale, ['allowed_classes' => false])
 $WpUploadFilesForSale = unserialize($ecommerceEntry->WpUploadFilesForSale);
```

### 🟡 LFI — `index.php:1011` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -1011 +1011 @@
+// FIX: use an allowlist; validate_file($fileUrl) and restrict to a known base dir
 readfile($fileUrl);
```

### 🟡 LFI — `shortcodes/cg_galleries.php:62` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/shortcodes/cg_galleries.php
+++ b/shortcodes/cg_galleries.php
@@ -62 +62 @@
+// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 $options = json_decode(file_get_contents($optionsFile),true);
```

### 🟡 LFI — `v10/v10-admin/copy-gallery-images.php:95` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/copy-gallery-images.php
+++ b/v10/v10-admin/copy-gallery-images.php
@@ -95 +95 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($galleryUpload . '/json/' . $nextIDgallery . '-collect-cat-ids-array.json', 'r');
```

### 🟡 LFI — `v10/v10-admin/copy-gallery-images.php:327` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/copy-gallery-images.php
+++ b/v10/v10-admin/copy-gallery-images.php
@@ -327 +327 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($backToGalleryFile, 'w');
```

### 🟡 LFI — `v10/v10-admin/copy-gallery-images.php:335` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/copy-gallery-images.php
+++ b/v10/v10-admin/copy-gallery-images.php
@@ -335 +335 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($backToGalleryFile, 'w');
```

### 🟡 LFI — `v10/v10-admin/copy-gallery-images.php:345` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/copy-gallery-images.php
+++ b/v10/v10-admin/copy-gallery-images.php
@@ -345 +345 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($galleryUpload . '/json/' . $nextIDgallery . '-collect-input-ids-array.json', 'r');
```

### 🟡 SQLI — `v10/v10-admin/ecommerce/change-invoice-processing.php:6` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/ecommerce/change-invoice-processing.php
+++ b/v10/v10-admin/ecommerce/change-invoice-processing.php
@@ -6 +6 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $Order )   /* never interpolate raw */
 $Order = $wpdb->get_row("SELECT * FROM $tablename_ecommerce_orders WHERE OrderIdHash = '$OrderId' LIMIT 1");
```

### 🟡 DESERIALIZE — `v10/v10-admin/ecommerce/show-order.php:34` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/ecommerce/show-order.php
+++ b/v10/v10-admin/ecommerce/show-order.php
@@ -34 +34 @@
+// FIX: json_decode($LogForDatabase) OR unserialize($LogForDatabase, ['allowed_classes' => false])
 $LogForDatabase = unserialize($Order->LogForDatabase);
```

### 🟡 DESERIALIZE — `v10/v10-admin/ecommerce/show-order.php:79` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/ecommerce/show-order.php
+++ b/v10/v10-admin/ecommerce/show-order.php
@@ -79 +79 @@
+// FIX: json_decode($RawDataWhenBuyed[$OrderItem->pid]) OR unserialize($RawDataWhenBuyed[$OrderItem->pid], ['allowed_classes' => false])
 $RawDataWhenBuyed[$OrderItem->pid] = unserialize($OrderItem->RawData);
```

### 🟡 DESERIALIZE — `v10/v10-admin/ecommerce/show-order.php:122` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/ecommerce/show-order.php
+++ b/v10/v10-admin/ecommerce/show-order.php
@@ -122 +122 @@
+// FIX: json_decode($LogForDatabase['purchase_units']) OR unserialize($LogForDatabase['purchase_units'], ['allowed_classes' => false])
 $LogForDatabase['purchase_units'][0]['items'][$key]['WpUploadFilesForSale'] = unserialize($OrderItem->WpUploadFilesForSale);
```

### 🟡 DESERIALIZE — `v10/v10-admin/ecommerce/show-orders.php:246` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/ecommerce/show-orders.php
+++ b/v10/v10-admin/ecommerce/show-orders.php
@@ -246 +246 @@
+// FIX: json_decode($LogForDatabase) OR unserialize($LogForDatabase, ['allowed_classes' => false])
 $LogForDatabase =  unserialize($saleOrder->LogForDatabase);
```

### 🟡 DESERIALIZE — `v10/v10-admin/export/export-images-data.php:125` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/export/export-images-data.php
+++ b/v10/v10-admin/export/export-images-data.php
@@ -125 +125 @@
+// FIX: json_decode($selectContentField) OR unserialize($selectContentField, ['allowed_classes' => false])
 $selectContentField = unserialize($value->Field_Content);
```

### 🟡 DESERIALIZE — `v10/v10-admin/export/export-images-data.php:133` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/export/export-images-data.php
+++ b/v10/v10-admin/export/export-images-data.php
@@ -133 +133 @@
+// FIX: json_decode($selectContentField) OR unserialize($selectContentField, ['allowed_classes' => false])
 $selectContentField = unserialize($value->Field_Content);
```

### 🟡 DESERIALIZE — `v10/v10-admin/export/export-images-data.php:662` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/export/export-images-data.php
+++ b/v10/v10-admin/export/export-images-data.php
@@ -662 +662 @@
+// FIX: json_decode($ExifData) OR unserialize($ExifData, ['allowed_classes' => false])
 $ExifData = unserialize($value->Exif);
```

### 🟡 LFI — `v10/v10-admin/export/export-mail-log-data.php:15` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/export/export-mail-log-data.php
+++ b/v10/v10-admin/export/export-mail-log-data.php
@@ -15 +15 @@
+// FIX: use an allowlist; validate_file($downloadContent) and restrict to a known base dir
 $downloadContent .= file_get_contents($file);
```

### 🟡 LFI — `v10/v10-admin/export/export-mail-log-data.php:20` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/export/export-mail-log-data.php
+++ b/v10/v10-admin/export/export-mail-log-data.php
@@ -20 +20 @@
+// FIX: use an allowlist; validate_file($downloadContent) and restrict to a known base dir
 $downloadContent .= file_get_contents($fileGeneral);
```

### 🟡 LFI — `v10/v10-admin/export/export-mail-log-data.php:50` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/export/export-mail-log-data.php
+++ b/v10/v10-admin/export/export-mail-log-data.php
@@ -50 +50 @@
+// FIX: use an allowlist; validate_file($fileDownload) and restrict to a known base dir
 readfile($fileDownload);
```

### 🟡 SQLI — `v10/v10-admin/export/export-user-data-registry.php:167` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/export/export-user-data-registry.php
+++ b/v10/v10-admin/export/export-user-data-registry.php
@@ -167 +167 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $userFieldContent )   /* never interpolate raw */
 @$userFieldContent = $wpdb->get_var("SELECT Field_Content FROM $tablename_contest_gal1ery_create_user_entries WHERE f_input_id = '$f_input_id' AND wp_user_id = '$userId'");
```

### 🟡 LFI — `v10/v10-admin/gallery-transfer/gallery-transfer.php:886` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery-transfer/gallery-transfer.php
+++ b/v10/v10-admin/gallery-transfer/gallery-transfer.php
@@ -886 +886 @@
+// FIX: use an allowlist; validate_file($zip_handle) and restrict to a known base dir
 $zip_handle = fopen($state['zip_file'],'rb');
```

### 🟡 DESERIALIZE — `v10/v10-admin/gallery/delete-pics.php:80` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/delete-pics.php
+++ b/v10/v10-admin/gallery/delete-pics.php
@@ -80 +80 @@
+// FIX: json_decode($MultipleFiles) OR unserialize($MultipleFiles, ['allowed_classes' => false])
 $MultipleFiles = unserialize($rowObject->MultipleFiles);
```

### 🟡 LFI — `v10/v10-admin/gallery/gallery.php:169` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/gallery.php
+++ b/v10/v10-admin/gallery/gallery.php
@@ -169 +169 @@
+// FIX: use an allowlist; validate_file($mailExceptions) and restrict to a known base dir
 $mailExceptions = file_get_contents($fileMailExceptions);
```

### 🟡 LFI — `v10/v10-admin/gallery/gallery.php:888` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/gallery.php
+++ b/v10/v10-admin/gallery/gallery.php
@@ -888 +888 @@
+// FIX: use an allowlist; validate_file($imageData) and restrict to a known base dir
 $imageData=trim(base64_encode(file_get_contents($source)));
```

### 🟡 DESERIALIZE — `v10/v10-admin/gallery/get-data.php:147` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/get-data.php
+++ b/v10/v10-admin/gallery/get-data.php
@@ -147 +147 @@
+// FIX: json_decode($upload_form_inputs[$key]) OR unserialize($upload_form_inputs[$key], ['allowed_classes' => false])
 $upload_form_inputs[$key]->Field_Content = unserialize($upload_input->Field_Content);
```

### 🟡 LFI — `v10/v10-admin/gallery/save-categories-changes.php:34` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/save-categories-changes.php
+++ b/v10/v10-admin/gallery/save-categories-changes.php
@@ -34 +34 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($jsonFile, 'r');
```

### 🟡 LFI — `v10/v10-admin/gallery/save-categories-changes.php:141` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/save-categories-changes.php
+++ b/v10/v10-admin/gallery/save-categories-changes.php
@@ -141 +141 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($categoriesFile, 'w');
```

### 🟡 LFI — `v10/v10-admin/gallery/save-categories-changes.php:180` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/save-categories-changes.php
+++ b/v10/v10-admin/gallery/save-categories-changes.php
@@ -180 +180 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($jsonFile, 'w');
```

### 🟡 LFI — `v10/v10-admin/gallery/save-shortcode-interval-conf.php:34` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/save-shortcode-interval-conf.php
+++ b/v10/v10-admin/gallery/save-shortcode-interval-conf.php
@@ -34 +34 @@
+// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 $options = json_decode(file_get_contents($optionsPath),true);
```

### 🟡 LFI — `v10/v10-admin/gallery/save-shortcode-interval-conf.php:116` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/save-shortcode-interval-conf.php
+++ b/v10/v10-admin/gallery/save-shortcode-interval-conf.php
@@ -116 +116 @@
+// FIX: use an allowlist; validate_file($optionsReal) and restrict to a known base dir
 $optionsReal = json_decode(file_get_contents($optionsPath),true);
```

### 🟡 LFI — `v10/v10-admin/gallery/show-comments.php:52` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/show-comments.php
+++ b/v10/v10-admin/gallery/show-comments.php
@@ -52 +52 @@
+// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 $options = json_decode(file_get_contents($options),true);
```

### 🟡 LFI — `v10/v10-admin/gallery/show-comments.php:161` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/show-comments.php
+++ b/v10/v10-admin/gallery/show-comments.php
@@ -161 +161 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($jsonFile, 'r');
```

### 🟡 LFI — `v10/v10-admin/gallery/show-comments.php:245` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/show-comments.php
+++ b/v10/v10-admin/gallery/show-comments.php
@@ -245 +245 @@
+// FIX: use an allowlist; validate_file($fileImageCommentArray) and restrict to a known base dir
 $fileImageCommentArray = json_decode(file_get_contents($fileImageComment),true);
```

### 🟡 LFI — `v10/v10-admin/gallery/show-comments.php:277` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/show-comments.php
+++ b/v10/v10-admin/gallery/show-comments.php
@@ -277 +277 @@
+// FIX: use an allowlist; validate_file($fileImageCommentArray) and restrict to a known base dir
 $fileImageCommentArray = json_decode(file_get_contents($fileImageComment),true);
```

### 🟡 LFI — `v10/v10-admin/gallery/show-comments.php:292` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/show-comments.php
+++ b/v10/v10-admin/gallery/show-comments.php
@@ -292 +292 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($jsonFile, 'w');
```

### 🟡 LFI — `v10/v10-admin/gallery/show-comments.php:355` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/show-comments.php
+++ b/v10/v10-admin/gallery/show-comments.php
@@ -355 +355 @@
+// FIX: use an allowlist; validate_file($dirImageCommentsFileData) and restrict to a known base dir
 $dirImageCommentsFileData = json_decode(file_get_contents($dirImageCommentsFile),true);
```

### 🟡 DESERIALIZE — `v10/v10-admin/gallery/show-comments.php:374` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/show-comments.php
+++ b/v10/v10-admin/gallery/show-comments.php
@@ -374 +374 @@
+// FIX: json_decode($MultipleFilesUnserialized) OR unserialize($MultipleFilesUnserialized, ['allowed_classes' => false])
 $MultipleFilesUnserialized = unserialize($imageData->MultipleFiles);
```

### 🟡 LFI — `v10/v10-admin/gallery/show-comments.php:560` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/show-comments.php
+++ b/v10/v10-admin/gallery/show-comments.php
@@ -560 +560 @@
+// FIX: use an allowlist; validate_file($select_comments) and restrict to a known base dir
 $select_comments = json_decode(file_get_contents($jsonFile),true);
```

### 🟡 DESERIALIZE — `v10/v10-admin/gallery/sort-gallery-files.php:70` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/sort-gallery-files.php
+++ b/v10/v10-admin/gallery/sort-gallery-files.php
@@ -70 +70 @@
+// FIX: json_decode($MultipleFilesUnserialized) OR unserialize($MultipleFilesUnserialized, ['allowed_classes' => false])
 $MultipleFilesUnserialized = unserialize($galleryFile->MultipleFiles);
```

### 🟡 DESERIALIZE — `v10/v10-admin/gallery/sort-gallery-files.php:129` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/sort-gallery-files.php
+++ b/v10/v10-admin/gallery/sort-gallery-files.php
@@ -129 +129 @@
+// FIX: json_decode($postMetaImageFileUnserialized) OR unserialize($postMetaImageFileUnserialized, ['allowed_classes' => false])
 $postMetaImageFileUnserialized = unserialize($postMetaImageFile->meta_value);
```

### 🟡 LFI — `v10/v10-admin/gallery/wp-uploader.php:266` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/wp-uploader.php
+++ b/v10/v10-admin/gallery/wp-uploader.php
@@ -266 +266 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($jsonFile, 'w');
```

### 🟡 LFI — `v10/v10-admin/options/corrections-and-improvements.php:287` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/options/corrections-and-improvements.php
+++ b/v10/v10-admin/options/corrections-and-improvements.php
@@ -287 +287 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($file, 'r');
```

### 🟡 LFI — `v10/v10-admin/options/edit-options.php:945` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/options/edit-options.php
+++ b/v10/v10-admin/options/edit-options.php
@@ -945 +945 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($jsonOptionsFile, 'r');
```

### 🟡 LFI — `v10/v10-admin/upload/get-data-create-upload-v10.php:93` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/upload/get-data-create-upload-v10.php
+++ b/v10/v10-admin/upload/get-data-create-upload-v10.php
@@ -93 +93 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($optionsFile, 'r');
```

### 🟡 LFI — `v10/v10-admin/upload/get-data-create-upload-v10.php:262` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/upload/get-data-create-upload-v10.php
+++ b/v10/v10-admin/upload/get-data-create-upload-v10.php
@@ -262 +262 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($optionsFile, 'w');
```

### 🟡 SQLI — `v10/v10-admin/users/frontend/registry/users-registry-check-after-email-or-pin-confirmation.php:359` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/users/frontend/registry/users-registry-check-after-email-or-pin-confirmation.php
+++ b/v10/v10-admin/users/frontend/registry/users-registry-check-after-email-or-pin-confirmation.php
@@ -359 +359 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $attach_id )   /* never interpolate raw */
 $attach_id = $wpdb->get_var("SELECT Field_Content FROM $tablenameCreateUserEntries WHERE Field_Type = 'profile-image' AND activation_key = '".$cgkey."' LIMIT 1");
```

### 🟡 DESERIALIZE — `v10/v10-admin/votes/show-votes.php:160` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -160 +160 @@
+// FIX: json_decode($MultipleFilesUnserialized) OR unserialize($MultipleFilesUnserialized, ['allowed_classes' => false])
 $MultipleFilesUnserialized = unserialize($imageData->MultipleFiles);
```

### 🟡 SQLI — `v10/v10-admin/votes/show-votes.php:187` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -187 +187 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wp_image_info )   /* never interpolate raw */
 $wp_image_info = $wpdb->get_row("SELECT * FROM $table_posts WHERE ID = '$WpUpload'");
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:298` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -298 +298 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id=\'cgVotesExport\'>
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:322` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -322 +322 @@
+// FIX: esc_html( $sourceOriginalImgShow )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="'.$sourceOriginalImgShow.'" target="_blank" title="Show full size">';
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:324` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -324 +324 @@
+// FIX: esc_html( $ImgType )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="cg-votes-image-visual-content-file-type-'.$ImgType.'">';
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:329` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -329 +329 @@
+// FIX: esc_html( $sourceOriginalImgShow )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="'.$sourceOriginalImgShow.'" target="_blank" title="Show file" alt="Show file">';
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:331` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -331 +331 @@
+// FIX: esc_html( $sourceOriginalImgShow )   /* or esc_attr / wp_kses_post depending on context */
 echo '<source src="'.$sourceOriginalImgShow.'" type="video/mp4">';
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:332` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -332 +332 @@
+// FIX: esc_html( $sourceOriginalImgShow )   /* or esc_attr / wp_kses_post depending on context */
 echo '<source src="'.$sourceOriginalImgShow.'" type="video/'.$ImgType.'">';
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:337` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -337 +337 @@
+// FIX: esc_html( $sourceOriginalImgShow )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="'.$sourceOriginalImgShow.'" target="_blank" title="Show full size"><div class="cg'.$rThumb.'degree cg_backend_image" style="background: url('.$imageThumb.') center center no-repeat;"></div></a>';
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:341` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -341 +341 @@
+// FIX: esc_html( $image_url )   /* or esc_attr / wp_kses_post depending on context */
 echo '<iframe  width="300" height="200" src="'.$image_url.'"  ></iframe>';
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:345` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -345 +345 @@
+// FIX: esc_html( $image_url )   /* or esc_attr / wp_kses_post depending on context */
 echo '<iframe  width="300" height="200" src="'.$image_url.'"  ></iframe>';
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:379` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -379 +379 @@
+// FIX: esc_html( $imageData )   /* or esc_attr / wp_kses_post depending on context */
 echo "<strong>Upload form entry ID:</strong> $imageData->id";
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:381` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -381 +381 @@
+// FIX: esc_html( $imageData )   /* or esc_attr / wp_kses_post depending on context */
 echo "<strong>Entry ID:</strong> $imageData->id";
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:385` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -385 +385 @@
+// FIX: esc_html( $userIP )   /* or esc_attr / wp_kses_post depending on context */
 echo "<strong>IP:</strong><span style='font-size:12px;'>$userIP</span>";
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:388` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -388 +388 @@
+// FIX: esc_html( $CookieId )   /* or esc_attr / wp_kses_post depending on context */
 echo "<strong>Cookie ID:</strong><br><span style='font-size:12px;'>$CookieId</span>";
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:406` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -406 +406 @@
+// FIX: esc_html( $post_title )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div class='cg-votes-image-info-content'>$post_title</div>";
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:409` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -409 +409 @@
+// FIX: esc_html( $imageData )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div class='cg-votes-image-info-content'><span id='cgVotesUploadTimeTimestamp'>$imageData->Timestamp</span>$uploadTime</div>";
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:432` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -432 +432 @@
+// FIX: esc_html( $countStoShow )   /* or esc_attr / wp_kses_post depending on context */
 echo $countStoShow;
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:494` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -494 +494 @@
+// FIX: esc_html( $iR )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div class='cg_backend_star_number'>".$iR."</div>";
```

### 🟡 XSS — `v10/v10-admin/votes/show-votes.php:496` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -496 +496 @@
+// FIX: esc_html( $iR )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div class='cg_stars_overview_countR cg_rating_value_countR".$iR."' >".${'countR'.$iR}."</div>";
```

### 🟡 LFI — `v10/v10-frontend/data/comment/show-set-comments-v10.php:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -40 +40 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($options, 'r');
```

### 🟡 LFI — `v10/v10-frontend/data/comment/show-set-comments-v10.php:169` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -169 +169 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($commentsFile, 'r');
```

### 🟡 LFI — `v10/v10-frontend/data/comment/show-set-comments-v10.php:202` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -202 +202 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($commentsFile, 'w');
```

### 🟡 LFI — `v10/v10-frontend/data/comment/show-set-comments-v10.php:251` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -251 +251 @@
+// FIX: use an allowlist; validate_file($dirImageCommentsFileData) and restrict to a known base dir
 $dirImageCommentsFileData = json_decode(file_get_contents($dirImageCommentsFile),true);
```

### 🟡 LFI — `v10/v10-frontend/data/comment/show-set-comments-v10.php:300` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -300 +300 @@
+// FIX: use an allowlist; validate_file($jsonFileData) and restrict to a known base dir
 $jsonFileData = json_decode(file_get_contents($jsonFile),true);
```

### 🟡 LFI — `v10/v10-frontend/data/comment/show-set-comments-v10.php:418` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -418 +418 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($dataFile, 'r');
```

### 🟡 LFI — `v10/v10-frontend/data/rating/rate-picture-five-star.php:36` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/rating/rate-picture-five-star.php
+++ b/v10/v10-frontend/data/rating/rate-picture-five-star.php
@@ -36 +36 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($options, 'r');
```

### 🟡 LFI — `v10/v10-frontend/data/rating/rate-picture-five-star.php:183` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/rating/rate-picture-five-star.php
+++ b/v10/v10-frontend/data/rating/rate-picture-five-star.php
@@ -183 +183 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($jsonCategoriesFile, 'r');
```

### 🟡 LFI — `v10/v10-frontend/data/rating/rate-picture-five-star.php:430` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/rating/rate-picture-five-star.php
+++ b/v10/v10-frontend/data/rating/rate-picture-five-star.php
@@ -430 +430 @@
+// FIX: use an allowlist; validate_file($imageData) and restrict to a known base dir
 $imageData = json_decode(file_get_contents($imageData),true);
```

### 🟡 LFI — `v10/v10-frontend/data/rating/rate-picture-one-star.php:34` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/rating/rate-picture-one-star.php
+++ b/v10/v10-frontend/data/rating/rate-picture-one-star.php
@@ -34 +34 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($options, 'r');
```

### 🟡 LFI — `v10/v10-frontend/data/rating/rate-picture-one-star.php:136` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/rating/rate-picture-one-star.php
+++ b/v10/v10-frontend/data/rating/rate-picture-one-star.php
@@ -136 +136 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($jsonCategoriesFile, 'r');
```

### 🟡 LFI — `v10/v10-frontend/data/rating/rate-picture-one-star.php:384` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/rating/rate-picture-one-star.php
+++ b/v10/v10-frontend/data/rating/rate-picture-one-star.php
@@ -384 +384 @@
+// FIX: use an allowlist; validate_file($imageData) and restrict to a known base dir
 $imageData = json_decode(file_get_contents($imageData),true);
```

### 🟡 LFI — `v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php:87` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
@@ -87 +87 @@
+// FIX: use an allowlist; validate_file($jsonFileData) and restrict to a known base dir
 $jsonFileData = json_decode(file_get_contents($jsonFile),true);
```

### 🟡 LFI — `v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
@@ -101 +101 @@
+// FIX: use an allowlist; validate_file($jsonFileData) and restrict to a known base dir
 $jsonFileData = json_decode(file_get_contents($jsonFile),true);
```

### 🟡 LFI — `v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php:107` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
@@ -107 +107 @@
+// FIX: use an allowlist; validate_file($OptionsDataEachGallery[$GalleryID]) and restrict to a known base dir
 $OptionsDataEachGallery[$GalleryID] = json_decode(file_get_contents($optionsFile),true);
```

### 🟡 SQLI — `v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php:117` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
@@ -117 +117 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $ecommerceFilesSQL )   /* never interpolate raw */
 $ecommerceFilesSQL = $wpdb->get_results( "SELECT * FROM $tablenameEcommerceEntries WHERE GalleryID = $GalleryID AND (".implode(' OR ',$collectedIdsArray).") " );
```

### 🟡 DESERIALIZE — `v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php:130` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
@@ -130 +130 @@
+// FIX: json_decode($EcommerceFilesDataEachGallery[$GalleryID]) OR unserialize($EcommerceFilesDataEachGallery[$GalleryID], ['allowed_classes' => false])
 $EcommerceFilesDataEachGallery[$GalleryID][$pid]['WpUploadFilesPosts'] = !empty($EcommerceFilesDataEachGallery[$GalleryID][$pid]['WpUploadFilesPosts']) ? unserialize($EcommerceFilesDataEachGallery[$GalleryID][$pid]['WpUploadFilesPosts']) : '';
```

### 🟡 DESERIALIZE — `v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php:131` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
@@ -131 +131 @@
+// FIX: json_decode($EcommerceFilesDataEachGallery[$GalleryID]) OR unserialize($EcommerceFilesDataEachGallery[$GalleryID], ['allowed_classes' => false])
 $EcommerceFilesDataEachGallery[$GalleryID][$pid]['WpUploadFilesPostMeta'] = !empty($EcommerceFilesDataEachGallery[$GalleryID][$pid]['WpUploadFilesPostMeta']) ? unserialize($EcommerceFilesDataEachGallery[$GalleryID][$pid]['WpUploadFilesPostMeta']) : '';
```

### 🟡 DESERIALIZE — `v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php:132` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
@@ -132 +132 @@
+// FIX: json_decode($EcommerceFilesDataEachGallery[$GalleryID]) OR unserialize($EcommerceFilesDataEachGallery[$GalleryID], ['allowed_classes' => false])
 $EcommerceFilesDataEachGallery[$GalleryID][$pid]['WpUploadFilesForSale'] = !empty($EcommerceFilesDataEachGallery[$GalleryID][$pid]['WpUploadFilesForSale']) ? unserialize($EcommerceFilesDataEachGallery[$GalleryID][$pid]['WpUploadFilesForSale']) : '';
```

### 🟡 DESERIALIZE — `v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php:133` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-get-raw-data-from-galleries.php
@@ -133 +133 @@
+// FIX: json_decode($EcommerceFilesDataEachGallery[$GalleryID]) OR unserialize($EcommerceFilesDataEachGallery[$GalleryID], ['allowed_classes' => false])
 $EcommerceFilesDataEachGallery[$GalleryID][$pid]['WatermarkSettings'] = !empty($EcommerceFilesDataEachGallery[$GalleryID][$pid]['WatermarkSettings']) ? unserialize($EcommerceFilesDataEachGallery[$GalleryID][$pid]['WatermarkSettings']) : '';
```

### 🟡 DESERIALIZE — `v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php:92` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php
@@ -92 +92 @@
+// FIX: json_decode($LogForDatabase) OR unserialize($LogForDatabase, ['allowed_classes' => false])
 $LogForDatabase = unserialize($Order->LogForDatabase);
```

### 🟡 DESERIALIZE — `v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php:131` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php
@@ -131 +131 @@
+// FIX: json_decode($RawDataWhenBuyed[$OrderItem->pid]) OR unserialize($RawDataWhenBuyed[$OrderItem->pid], ['allowed_classes' => false])
 $RawDataWhenBuyed[$OrderItem->pid] = unserialize($OrderItem->RawData);
```

### 🟡 DESERIALIZE — `v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php:181` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php
@@ -181 +181 @@
+// FIX: json_decode($LogForDatabase['purchase_units']) OR unserialize($LogForDatabase['purchase_units'], ['allowed_classes' => false])
 $LogForDatabase['purchase_units'][0]['items'][$key]['WpUploadFilesForSale'] = unserialize($OrderItem->WpUploadFilesForSale);
```

### 🟡 XSS — `v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php:379` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-show-order-frontend.php
@@ -379 +379 @@
+// FIX: esc_html( $FeControlsStyleOrder )   /* or esc_attr / wp_kses_post depending on context */
 echo "<div  id='mainCGdivOrderContainer'  class='mainCGdivOrderContainer mainCGdiv $FeControlsStyleOrder $BorderRadiusOrder'>
```

### 🟡 DESERIALIZE — `v10/v10-frontend/gallery/gallery-user-delete-image.php:137` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/gallery/gallery-user-delete-image.php
+++ b/v10/v10-frontend/gallery/gallery-user-delete-image.php
@@ -137 +137 @@
+// FIX: json_decode($MultipleFilesToDelete) OR unserialize($MultipleFilesToDelete, ['allowed_classes' => false])
 $MultipleFilesToDelete = [$pictureID => unserialize($MultipleFilesFromUserFrontendDelete)];
```

### 🟡 DESERIALIZE — `v10/v10-frontend/gallery/gallery-user-edit-image-data.php:144` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
+++ b/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
@@ -144 +144 @@
+// FIX: json_decode($fieldContent) OR unserialize($fieldContent, ['allowed_classes' => false])
 $fieldContent = unserialize($field->Field_Content);
```

### 🟡 LFI — `v10/v10-frontend/gallery/gallery-user-edit-image-data.php:237` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
+++ b/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
@@ -237 +237 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($jsonFile, 'r');
```

### 🟡 LFI — `v10/v10-frontend/gallery/gallery-user-edit-image-data.php:266` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
+++ b/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
@@ -266 +266 @@
+// FIX: use an allowlist; validate_file($imageInfoFileDataArray) and restrict to a known base dir
 $imageInfoFileDataArray = json_decode(file_get_contents($filePath),true);
```

### 🟡 LFI — `v10/v10-frontend/user_upload/users-upload-check.php:91` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -91 +91 @@
+// FIX: use an allowlist; validate_file($optionsSource) and restrict to a known base dir
 $optionsSource =json_decode(file_get_contents($optionsPath),true);
```

### 🟡 LFI — `v10/v10-frontend/user_upload/users-upload-check.php:105` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -105 +105 @@
+// FIX: use an allowlist; validate_file($options) and restrict to a known base dir
 $options = json_decode(file_get_contents($optionsPath),true);
```

### 🟡 DESERIALIZE — `v10/v10-frontend/user_upload/users-upload-check.php:310` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -310 +310 @@
+// FIX: json_decode($row) OR unserialize($row, ['allowed_classes' => false])
 $row->Field_Content = unserialize($row->Field_Content);
```

### 🟡 XSS — `v10/v10-frontend/user_upload/users-upload-check.php:457` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -457 +457 @@
+// FIX: esc_html( $fieldType )   /* or esc_attr / wp_kses_post depending on context */
 echo "Please don't manipulate the form. Field_Type: $fieldType , required manipulated";die;
```

### 🟡 XSS — `v10/v10-frontend/user_upload/users-upload-check.php:485` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -485 +485 @@
+// FIX: esc_html( $fieldType )   /* or esc_attr / wp_kses_post depending on context */
 echo "Please do not manipulate the form. Field_Type: $fieldType , minimum characters manipulated";die;
```

### 🟡 XSS — `v10/v10-frontend/user_upload/users-upload-check.php:505` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -505 +505 @@
+// FIX: esc_html( $fieldType )   /* or esc_attr / wp_kses_post depending on context */
 echo "Please do not manipulate the form. Field_Type: $fieldType , maximum characters manipulated";die;
```

### 🟡 LFI — `v10/v10-frontend/user_upload/users-upload-check.php:1618` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -1618 +1618 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($jsonFile, 'w');
```

### 🔵 XSS — `functions/backend/ajax/openai/post-cg-edit-openai-image.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/backend/ajax/openai/post-cg-edit-openai-image.php
+++ b/functions/backend/ajax/openai/post-cg-edit-openai-image.php
@@ -44 +44 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 print_r($_POST);
```

### 🔵 XSS — `functions/backend/ajax/openai/post-cg-generate-openai-image.php:24` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/backend/ajax/openai/post-cg-generate-openai-image.php
+++ b/functions/backend/ajax/openai/post-cg-generate-openai-image.php
@@ -24 +24 @@
+                   // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                    print_r($_POST);
```

### 🔵 XSS — `functions/backend/ajax/openai/post-cg-generate-openai-image.php:86` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/backend/ajax/openai/post-cg-generate-openai-image.php
+++ b/functions/backend/ajax/openai/post-cg-generate-openai-image.php
@@ -86 +86 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 print_r($_POST);
```

### 🔵 SQLI — `v10/v10-admin/export/export-user-data-registry.php:65` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Both engines agree input reaches wpdb->get_results, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/export/export-user-data-registry.php
+++ b/v10/v10-admin/export/export-user-data-registry.php
@@ -65 +65 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $selectWPusers )   /* never interpolate raw */
             $selectWPusers = $wpdb->get_results("SELECT * FROM $wpUsers ORDER BY id ASC LIMIT $start, $step");
```

### 🔵 XSS — `v10/v10-admin/options/change-options-and-sizes.php:2681` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/options/change-options-and-sizes.php
+++ b/v10/v10-admin/options/change-options-and-sizes.php
@@ -2681 +2681 @@
+            // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
             print_r($order);
```

### 🔵 PATH_TRAVERSAL — `v10/v10-admin/options/change-options-and-sizes.php:3100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/options/change-options-and-sizes.php
+++ b/v10/v10-admin/options/change-options-and-sizes.php
@@ -3100 +3100 @@
+	        // FIX: sanitize_file_name( basename( $galleriesOptionsPath ) ) + base-dir containment check
 	        file_put_contents($galleriesOptionsPath,json_encode($_POST['cg_galleries']));
```

### 🔵 XSS — `v10/v10-admin/upload/get-data-create-upload-v10.php:320` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/upload/get-data-create-upload-v10.php
+++ b/v10/v10-admin/upload/get-data-create-upload-v10.php
@@ -320 +320 @@
+        // FIX: esc_html( $_POST['upload'] )   /* or esc_attr / wp_kses_post depending on context */
         print_r($_POST['upload']);
```

### ⚪ XSS — `ajax/ajax-functions-backend.php:1967` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-backend.php
+++ b/ajax/ajax-functions-backend.php
@@ -1967 +1967 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             print_r($_POST);
```

### ⚪ XSS — `ajax/ajax-functions-backend.php:1990` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-backend.php
+++ b/ajax/ajax-functions-backend.php
@@ -1990 +1990 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             print_r($_POST);
```

### ⚪ PATH_TRAVERSAL — `functions/ecommerce/backend/gallery/cg-create-watermarked-image-and-return-attach-id.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-create-watermarked-image-and-return-attach-id.php
+++ b/functions/ecommerce/backend/gallery/cg-create-watermarked-image-and-return-attach-id.php
@@ -15 +15 @@
+        // FIX: sanitize_file_name( basename( $fullNewPath ) ) + base-dir containment check
         file_put_contents($fullNewPath,$content);
```

### ⚪ XSS — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php:7` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
@@ -7 +7 @@
+        // FIX: esc_html( $_FILES )   /* or esc_attr / wp_kses_post depending on context */
         print_r($_FILES);
```

### ⚪ XSS — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php:11` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
@@ -11 +11 @@
+        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
         print_r($_POST);
```

### ⚪ LFI — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php:122` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
@@ -122 +122 @@
+            // FIX: use an allowlist; validate_file($downloadKeyFile) and restrict to a known base dir
             file_put_contents($downloadKeyFile,file_get_contents($_FILES['cgSellContainer']['tmp_name']['DownloadKey']));
```

### ⚪ PATH_TRAVERSAL — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php:122` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
@@ -122 +122 @@
+            // FIX: sanitize_file_name( basename( $downloadKeyFile ) ) + base-dir containment check
             file_put_contents($downloadKeyFile,file_get_contents($_FILES['cgSellContainer']['tmp_name']['DownloadKey']));
```

### ⚪ LFI — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php:147` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
@@ -147 +147 @@
+            // FIX: use an allowlist; validate_file($serviceKeyFile) and restrict to a known base dir
             file_put_contents($serviceKeyFile,file_get_contents($_FILES['cgSellContainer']['tmp_name']['ServiceKey']));
```

### ⚪ PATH_TRAVERSAL — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php:147` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
@@ -147 +147 @@
+            // FIX: sanitize_file_name( basename( $serviceKeyFile ) ) + base-dir containment check
             file_put_contents($serviceKeyFile,file_get_contents($_FILES['cgSellContainer']['tmp_name']['ServiceKey']));
```

### ⚪ XSS — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php:152` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-activate.php
@@ -152 +152 @@
+        // FIX: esc_html( $_POST['cgSellContainer'] )   /* or esc_attr / wp_kses_post depending on context */
         print_r($_POST['cgSellContainer']);
```

### ⚪ XSS — `functions/ecommerce/backend/gallery/cg-ecommerce-sell-conf.php:6` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-ecommerce-sell-conf.php
+++ b/functions/ecommerce/backend/gallery/cg-ecommerce-sell-conf.php
@@ -6 +6 @@
+            // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
             print_r($_POST);
```

### ⚪ LFI — `functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php:381` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php
+++ b/functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php
@@ -381 +381 @@
+            // FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
             $fileContent = file_get_contents($_FILES['cgSellContainer']['tmp_name']['DownloadKey']);
```

### ⚪ PATH_TRAVERSAL — `functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php:382` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php
+++ b/functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php
@@ -382 +382 @@
+            // FIX: sanitize_file_name( basename( $ecommerceFileFolder ) ) + base-dir containment check
             file_put_contents($ecommerceFileFolder.$_FILES['cgSellContainer']['name']['DownloadKey'],$fileContent);
```

### ⚪ LFI — `functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php:391` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php
+++ b/functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php
@@ -391 +391 @@
+            // FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
             $fileContent = file_get_contents($_FILES['cgSellContainer']['tmp_name']['ServiceKey']);
```

### ⚪ PATH_TRAVERSAL — `functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php:392` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php
+++ b/functions/ecommerce/backend/gallery/cg-move-file-ecommerce-sell-folder.php
@@ -392 +392 @@
+            // FIX: sanitize_file_name( basename( $ecommerceFileFolder ) ) + base-dir containment check
             file_put_contents($ecommerceFileFolder.$_FILES['cgSellContainer']['name']['ServiceKey'],$fileContent);
```

### ⚪ XSS — `functions/ecommerce/backend/gallery/cg-move-file-from-ecommerce-sell-folder.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/ecommerce/backend/gallery/cg-move-file-from-ecommerce-sell-folder.php
+++ b/functions/ecommerce/backend/gallery/cg-move-file-from-ecommerce-sell-folder.php
@@ -9 +9 @@
+            // FIX: esc_html( $_POST['removeEcommerceEntryWpUploadIds'] )   /* or esc_attr / wp_kses_post depending on context */
             print_r($_POST['removeEcommerceEntryWpUploadIds']);
```

### ⚪ HEADER_INJECTION — `functions/general/cg-general-functions.php:1414` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/general/cg-general-functions.php
+++ b/functions/general/cg-general-functions.php
@@ -1414 +1414 @@
+			// FIX: strip CR/LF and sanitize before header( $galeryID )
 			setcookie('contest-gal1ery-'.$galeryID.'-'.$type, $cookieValue, time() + (20 * 365 * 24 * 60 * 60), "/");
```

### ⚪ FILE_UPLOAD — `v10/v10-admin/gallery-transfer/gallery-transfer.php:1178` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery-transfer/gallery-transfer.php
+++ b/v10/v10-admin/gallery-transfer/gallery-transfer.php
@@ -1178 +1178 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if(!move_uploaded_file($_FILES['cg_gallery_transfer_zip']['tmp_name'],$zip_file)){
```

### ⚪ XSS — `v10/v10-admin/gallery/change-gallery/0_change-gallery.php:12` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
+++ b/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
@@ -12 +12 @@
+// FIX: esc_html( $_POST['cg_multiple_files_for_post'] )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_POST['cg_multiple_files_for_post']);
```

### ⚪ XSS — `v10/v10-admin/gallery/change-gallery/0_change-gallery.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
+++ b/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
@@ -20 +20 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 echo print_r($_POST);
```

### ⚪ XSS — `v10/v10-admin/gallery/change-gallery/0_change-gallery.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
+++ b/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
@@ -20 +20 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 echo print_r($_POST);
```

### ⚪ XSS — `v10/v10-admin/gallery/change-gallery/0_change-gallery.php:259` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
+++ b/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
@@ -259 +259 @@
+// FIX: esc_html( $_POST['cg_rThumb'] )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_POST['cg_rThumb']);
```

### ⚪ XSS — `v10/v10-admin/gallery/change-gallery/0_change-gallery.php:300` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
+++ b/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
@@ -300 +300 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_POST);
```

### ⚪ XSS — `v10/v10-admin/gallery/change-gallery/0_change-gallery.php:305` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
+++ b/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
@@ -305 +305 @@
+    // FIX: esc_html( $_POST['cg_multiple_files_for_post'] )   /* or esc_attr / wp_kses_post depending on context */
     print_r($_POST['cg_multiple_files_for_post']);
```

### ⚪ DESERIALIZE — `v10/v10-admin/gallery/change-gallery/0_change-gallery.php:566` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
+++ b/v10/v10-admin/gallery/change-gallery/0_change-gallery.php
@@ -566 +566 @@
+				// FIX: json_decode($ecommerceEntry) OR unserialize($ecommerceEntry, ['allowed_classes' => false])
 				if(!empty($ecommerceEntry) && !empty($ecommerceEntry->WpUploadFilesForSale) && in_array(absint($_POST['cgWpUploadToReplace']),unserialize($ecommerceEntry->WpUploadFilesForSale))!==false){
```

### ⚪ XSS — `v10/v10-admin/gallery/delete-pics.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/delete-pics.php
+++ b/v10/v10-admin/gallery/delete-pics.php
@@ -65 +65 @@
+    // FIX: esc_html( $_POST['removeEcommerceEntryWpUploadIds'] )   /* or esc_attr / wp_kses_post depending on context */
     print_r($_POST['removeEcommerceEntryWpUploadIds']);
```

### ⚪ XSS — `v10/v10-admin/gallery/delete-pics.php:97` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/delete-pics.php
+++ b/v10/v10-admin/gallery/delete-pics.php
@@ -97 +97 @@
+        // FIX: esc_html( $deletedWpUploadsFromSpace )   /* or esc_attr / wp_kses_post depending on context */
         print_r($deletedWpUploadsFromSpace);
```

### ⚪ XSS — `v10/v10-admin/gallery/get-data.php:983` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/get-data.php
+++ b/v10/v10-admin/gallery/get-data.php
@@ -983 +983 @@
+    // FIX: esc_html( $_POST['dauswahl'] )   /* or esc_attr / wp_kses_post depending on context */
     echo @$_POST['dauswahl'];
```

### ⚪ XSS — `v10/v10-admin/gallery/get-data.php:1025` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/get-data.php
+++ b/v10/v10-admin/gallery/get-data.php
@@ -1025 +1025 @@
+// FIX: esc_html( $path )   /* or esc_attr / wp_kses_post depending on context */
 echo "$path";
```

### ⚪ XSS — `v10/v10-admin/gallery/get-data.php:1027` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/get-data.php
+++ b/v10/v10-admin/gallery/get-data.php
@@ -1027 +1027 @@
+// FIX: esc_html( $host )   /* or esc_attr / wp_kses_post depending on context */
 echo "$host";
```

### ⚪ XSS — `v10/v10-admin/options/change-options-and-sizes.php:5` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/options/change-options-and-sizes.php
+++ b/v10/v10-admin/options/change-options-and-sizes.php
@@ -5 +5 @@
+// FIX: esc_html( $_POST['AllowedCountriesTranslations'] )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_POST['AllowedCountriesTranslations']);
```

### ⚪ XSS — `v10/v10-admin/users/admin/registry/get-data-create-registry.php:112` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/users/admin/registry/get-data-create-registry.php
+++ b/v10/v10-admin/users/admin/registry/get-data-create-registry.php
@@ -112 +112 @@
+    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
     print_r($_POST);
```

### ⚪ XSS — `v10/v10-admin/users/frontend/registry/users-registry-check-registering-and-login.php:84` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/users/frontend/registry/users-registry-check-registering-and-login.php
+++ b/v10/v10-admin/users/frontend/registry/users-registry-check-registering-and-login.php
@@ -84 +84 @@
+    // FIX: esc_html( $cg_check )   /* or esc_attr / wp_kses_post depending on context */
     print_r($cg_check);
```

### ⚪ XSS — `v10/v10-admin/votes/show-votes.php:521` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -521 +521 @@
+                    // FIX: esc_html( $gid )   /* or esc_attr / wp_kses_post depending on context */
                     echo "<div id='cgFacebookGalleryDiv".$gid."' class='cg_gallery_facebook_div' >";
```

### ⚪ XSS — `v10/v10-admin/votes/show-votes.php:522` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -522 +522 @@
+                    // FIX: esc_html( $fbSiteUrl )   /* or esc_attr / wp_kses_post depending on context */
                     echo "<iframe src='".$fbSiteUrl."'  scrolling='no' class='cg_fb_like_iframe_slider_order' id='cg_fb_like_iframe_slider".$imageId."'  name='cg_fb_like_iframe_slider".$imageId."'></iframe>";
```

### ⚪ XSS — `v10/v10-admin/votes/show-votes.php:560` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -560 +560 @@
+            // FIX: esc_html( $imageId )   /* or esc_attr / wp_kses_post depending on context */
             echo "[ <a class='cg-votes-step-link' href='?page=".cg_get_version()."/index.php&image_id=$imageId&show_votes=true&option_id=$GalleryID&start=$stepStart&end=$stepEnd'>$stepStartToStart-$stepEnd</a> ]";
```

### ⚪ XSS — `v10/v10-frontend/ecommerce/ecommerce-get-stripe-payment-intent.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-get-stripe-payment-intent.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-get-stripe-payment-intent.php
@@ -33 +33 @@
+	// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 	print_r($data);
```

### ⚪ XSS — `v10/v10-frontend/ecommerce/ecommerce-payment-processing.php:5` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-payment-processing.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-payment-processing.php
@@ -5 +5 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_POST);
```

### ⚪ XSS — `v10/v10-frontend/ecommerce/ecommerce-payment-processing.php:26` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-payment-processing.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-payment-processing.php
@@ -26 +26 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_POST);
```

### ⚪ PATH_TRAVERSAL — `v10/v10-frontend/ecommerce/ecommerce-payment-processing.php:517` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-payment-processing.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-payment-processing.php
@@ -517 +517 @@
+// FIX: sanitize_file_name( basename( $logFilePath ) ) + base-dir containment check
 file_put_contents($logFilePath,json_encode($_POST));
```

### ⚪ XSS — `v10/v10-frontend/ecommerce/ecommerce-payment-processing.php:534` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/ecommerce/ecommerce-payment-processing.php
+++ b/v10/v10-frontend/ecommerce/ecommerce-payment-processing.php
@@ -534 +534 @@
+    // FIX: esc_html( $_POST['purchase_units'] )   /* or esc_attr / wp_kses_post depending on context */
     print_r($_POST['purchase_units'][0]['items']);
```

### ⚪ XSS — `v10/v10-frontend/gallery/gallery-user-edit-image-data.php:156` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
+++ b/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
@@ -156 +156 @@
+            // FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
             print_r($_REQUEST);
```

### ⚪ XSS — `v10/v10-frontend/gallery/gallery-user-edit-image-data.php:160` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
+++ b/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
@@ -160 +160 @@
+        // FIX: esc_html( $_REQUEST['cg-cat-id'] )   /* or esc_attr / wp_kses_post depending on context */
         print_r($_REQUEST['cg-cat-id']);
```

### ⚪ XSS — `v10/v10-frontend/gallery/gallery-user-edit-image-data.php:164` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
+++ b/v10/v10-frontend/gallery/gallery-user-edit-image-data.php
@@ -164 +164 @@
+        // FIX: esc_html( $_REQUEST['cg-field-id'] )   /* or esc_attr / wp_kses_post depending on context */
         print_r($_REQUEST['cg-field-id']);
```

### ⚪ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:26` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -26 +26 @@
+// FIX: esc_html( $_POST['PdfPreview'] )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_POST['PdfPreview']);
```

### ⚪ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:30` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -30 +30 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_POST);
```

### ⚪ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:34` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -34 +34 @@
+// FIX: esc_html( $_FILES )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_FILES);
```

### ⚪ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:40` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -40 +40 @@
+// FIX: esc_html( $_FILES )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_FILES);
```

### ⚪ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:76` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -76 +76 @@
+// FIX: esc_html( $_FILES )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_FILES);
```

### ⚪ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:80` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -80 +80 @@
+// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 print_r($_POST);
```

### ⚪ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:1041` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -1041 +1041 @@
+                        // FIX: esc_html( $form_input )   /* or esc_attr / wp_kses_post depending on context */
                         print_r($form_input);
```

### 🟣 BROKEN_ACCESS_CONTROL — `ajax/ajax-functions-backend.php:405` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:post_cg_move_to_another_gallery`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax post_cg_move_to_another_gallery() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ajax/ajax-functions-frontend.php:674` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:post_cg1l_current_frontend_nonce`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler post_cg1l_current_frontend_nonce() reads/renders post content or meta with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `ajax/ajax-functions-frontend.php:783` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:post_cg1l_login_user_by_key`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler post_cg1l_login_user_by_key() reads/renders post content or meta with NO authorization guard (no current_user_can/nonce/post_password_required). Possible broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `ajax/ajax-functions-frontend.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/ajax/ajax-functions-frontend.php
+++ b/ajax/ajax-functions-frontend.php
@@ -172 +172 @@
+		        // FIX: strip CR/LF and sanitize before header( $_POST['cgOrderIdHash'] )
 		        setcookie('cg_order',  cg_hash_function('---cg_order---'.sanitize_text_field($_POST['cgOrderIdHash'])), time() + ( 7 * 24 * 60 * 60), "/");
```

### ⚫ XSS — `v10/v10-admin/gallery/save-shortcode-interval-conf.php:134` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/save-shortcode-interval-conf.php
+++ b/v10/v10-admin/gallery/save-shortcode-interval-conf.php
@@ -134 +134 @@
+    // FIX: esc_html( $_POST['shortcodeType'] )   /* or esc_attr / wp_kses_post depending on context */
     var shortcodeType = <?php echo json_encode($_POST['shortcodeType']);?>;
```

### ⚫ XSS — `v10/v10-admin/gallery/save-shortcode-interval-conf.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/gallery/save-shortcode-interval-conf.php
+++ b/v10/v10-admin/gallery/save-shortcode-interval-conf.php
@@ -138 +138 @@
+    // FIX: esc_html( $intervalConf['shortcodeCheckIsActivated'] )   /* or esc_attr / wp_kses_post depending on context */
     var shortcodeCheckIsActivated = <?php echo json_encode($intervalConf['shortcodeCheckIsActivated']);?>;
```

### ⚫ XSS — `v10/v10-admin/votes/show-votes.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -355 +355 @@
+                // FIX: esc_html( $imageId )   /* or esc_attr / wp_kses_post depending on context */
                 var id = <?php echo json_encode($imageId); ?>;
```

### ⚫ XSS — `v10/v10-admin/votes/show-votes.php:367` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-admin/votes/show-votes.php
+++ b/v10/v10-admin/votes/show-votes.php
@@ -367 +367 @@
+                // FIX: esc_html( $imageId )   /* or esc_attr / wp_kses_post depending on context */
                 var id = <?php echo json_encode($imageId); ?>;
```

### ⚫ XSS — `v10/v10-frontend/data/comment/show-set-comments-v10.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -48 +48 @@
+        // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
         if(cgJsData[<?php echo json_encode($galeryIDuser);?>] && cgJsData[<?php echo json_encode($galeryIDuser);?>].vars){
```

### ⚫ XSS — `v10/v10-frontend/data/comment/show-set-comments-v10.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -49 +49 @@
+            // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
             cgJsData[<?php echo json_encode($galeryIDuser);?>].vars.commentSubmitResponse = {status: 'blocked'};
```

### ⚫ XSS — `v10/v10-frontend/data/comment/show-set-comments-v10.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -81 +81 @@
+        // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
         var galeryIDuser = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/data/comment/show-set-comments-v10.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -117 +117 @@
+        // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
         var galeryIDuser = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/data/comment/show-set-comments-v10.php:316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/data/comment/show-set-comments-v10.php
+++ b/v10/v10-frontend/data/comment/show-set-comments-v10.php
@@ -316 +316 @@
+        // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
         var galeryIDuser = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -96 +96 @@
+            // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
             var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -141 +141 @@
+                        // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
                         var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -203 +203 @@
+                        // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
                         var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -232 +232 @@
+                    // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
                     var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -370 +370 @@
+            // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
             var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -388 +388 @@
+            // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
             var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:448` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -448 +448 @@
+                        // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
                         var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:475` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -475 +475 @@
+                        // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
                         var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:496` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -496 +496 @@
+                        // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
                         var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:627` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -627 +627 @@
+                            // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
                             var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:705` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -705 +705 @@
+                            // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
                             var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:802` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -802 +802 @@
+                            // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
                             var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:1923` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -1923 +1923 @@
+                // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
                 var gid = <?php echo json_encode($galeryIDuser);?>;
```

### ⚫ XSS — `v10/v10-frontend/user_upload/users-upload-check.php:1994` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/v10/v10-frontend/user_upload/users-upload-check.php
+++ b/v10/v10-frontend/user_upload/users-upload-check.php
@@ -1994 +1994 @@
+        // FIX: esc_html( $galeryIDuser )   /* or esc_attr / wp_kses_post depending on context */
         var gid = <?php echo json_encode($galeryIDuser);?>;
```

---

```
======================================
Round Summary

Target:          contest-gallery
Version:         30.0.6
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      205  FalsePositives(x-verified): 24
Root Cause:      $content = file_get_contents($_POST['base64WatermarkedImageNew']);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
