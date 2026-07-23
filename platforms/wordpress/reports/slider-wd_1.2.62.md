# Vulnerability Scan Report — `slider-wd` v1.2.62

- Generated: 2026-07-23 10:44:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dce43bce5f31882e989124d844b3fc50f7946f197eeb8b02e6091ef1cf1d7dfb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| ⚫ likely_false_positive | 20 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/views/AdminView.php:36` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/views/AdminView.php
+++ b/admin/views/AdminView.php
@@ -36 +36 @@
+    // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
     ?><div class="wrap<?php echo (isset($_GET['action']) ? ' wd-wrap-ajax' : ''); ?>">
```

### 🟠 OPEN_REDIRECT — `filemanager/UploadHandler.php:768` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/filemanager/UploadHandler.php
+++ b/filemanager/UploadHandler.php
@@ -768 +768 @@
+          // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
           $this->header('Location: '.sprintf($redirect, rawurlencode($json)));
```

### 🟠 HEADER_INJECTION — `filemanager/UploadHandler.php:768` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/filemanager/UploadHandler.php
+++ b/filemanager/UploadHandler.php
@@ -768 +768 @@
+          // FIX: strip CR/LF and sanitize before header( $this )
           $this->header('Location: '.sprintf($redirect, rawurlencode($json)));
```

## Cross-verified false positives

### ⚫ LFI — `filemanager/UploadHandler.php:720` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/filemanager/UploadHandler.php
+++ b/filemanager/UploadHandler.php
@@ -720 +720 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             fopen('php://input', 'r'),
```

### ⚫ SSRF — `wd/includes/api.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/wd/includes/api.php
+++ b/wd/includes/api.php
@@ -56 +56 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_get("https://api.web-dorado.com/hash/" . $_SERVER['REMOTE_ADDR'] . "/" . $_SERVER['HTTP_HOST']);
```

### ⚫ XSS — `filemanager/view.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -37 +37 @@
+            // FIX: esc_html( $_GET['filemanager_msg'] )   /* or esc_attr / wp_kses_post depending on context */
             <strong style="font-size:14px"><?php echo esc_html(stripslashes($_GET['filemanager_msg'])); ?></strong>
```

### ⚫ XSS — `filemanager/view.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -70 +70 @@
+        // FIX: esc_html( $_REQUEST['dir'] )   /* or esc_attr / wp_kses_post depending on context */
         var dir = "<?php echo (isset($_REQUEST['dir']) ? trim(WDW_S_Library::esc_sanitize_data($_REQUEST, 'dir', 'sanitize_text_field')) : ''); ?>";
```

### ⚫ XSS — `filemanager/view.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -71 +71 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         var dirUrl = "<?php echo $this->controller->get_uploads_url() . (isset($_REQUEST['dir']) ? WDW_S_Library::esc_sanitize_data($_REQUEST, 'dir', 'sanitize_text_field') . '/' : ''); ?>";
```

### ⚫ XSS — `filemanager/view.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -72 +72 @@
+        // FIX: esc_html( $_REQUEST['callback'] )   /* or esc_attr / wp_kses_post depending on context */
         var callback = "<?php echo (isset($_REQUEST['callback']) ? esc_html($_REQUEST['callback']) : 'wds_add_image'); ?>";
```

### ⚫ XSS — `filemanager/view.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -73 +73 @@
+        // FIX: esc_html( $_REQUEST['image_for'] )   /* or esc_attr / wp_kses_post depending on context */
         var image_for = "<?php echo (isset($_REQUEST['image_for']) ? esc_html($_REQUEST['image_for']) : 'add_slides'); ?>";
```

### ⚫ XSS — `filemanager/view.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -74 +74 @@
+        // FIX: esc_html( $_REQUEST['slide_id'] )   /* or esc_attr / wp_kses_post depending on context */
         var slide_id = "<?php echo (isset($_REQUEST['slide_id']) ? esc_html($_REQUEST['slide_id']) : ''); ?>";
```

### ⚫ XSS — `filemanager/view.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -75 +75 @@
+        // FIX: esc_html( $_REQUEST['layer_id'] )   /* or esc_attr / wp_kses_post depending on context */
         var layer_id = "<?php echo (isset($_REQUEST['layer_id']) ? esc_html($_REQUEST['layer_id']) : ''); ?>";
```

### ⚫ XSS — `filemanager/view.php:255` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -255 +255 @@
+                // FIX: esc_html( $_REQUEST['image_for'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="ctrl_bar_btn btn_open wd-btn wd-btn-primary wd-btn-icon-add wd-btn-add none_select" onclick="onBtnOpenClick(event, this);"><?php echo ((isset($_REQUEST['image_for']) && esc_html($_REQUEST['image_for']) == 'add_slides') ? 'Add selected images to slider' : 'Add image to slider'); ?></a>
```

### ⚫ XSS — `filemanager/view.php:351` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -351 +351 @@
+        // FIX: esc_html( $_REQUEST['extensions'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="extensions" value="<?php echo (isset($_REQUEST['extensions']) ? esc_attr($_REQUEST['extensions']) : 'jpg,jpeg,png,gif'); ?>" />
```

### ⚫ XSS — `filemanager/view.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -352 +352 @@
+        // FIX: esc_html( $_REQUEST['callback'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="callback" value="<?php echo (isset($_REQUEST['callback']) ? esc_attr($_REQUEST['callback']) : 'wds_add_image'); ?>" />
```

### ⚫ XSS — `filemanager/view.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -353 +353 @@
+        // FIX: esc_html( $_REQUEST['image_for'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="image_for" value="<?php echo (isset($_REQUEST['image_for']) ? esc_attr($_REQUEST['image_for']) : 'add_slides'); ?>" />
```

### ⚫ XSS — `filemanager/view.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -354 +354 @@
+        // FIX: esc_html( $_REQUEST['slide_id'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="slide_id" value="<?php echo (isset($_REQUEST['slide_id']) ? esc_attr($_REQUEST['slide_id']) : ''); ?>" />
```

### ⚫ XSS — `filemanager/view.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -355 +355 @@
+        // FIX: esc_html( $_REQUEST['layer_id'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="layer_id" value="<?php echo (isset($_REQUEST['layer_id']) ? esc_attr($_REQUEST['layer_id']) : ''); ?>" />
```

### ⚫ XSS — `filemanager/view.php:359` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filemanager/view.php
+++ b/filemanager/view.php
@@ -359 +359 @@
+        // FIX: esc_html( $_REQUEST['dir'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="dir" value="<?php echo (isset($_REQUEST['dir']) ? str_replace('\\', '', WDW_S_Library::esc_sanitize_data($_REQUEST, 'dir', 'sanitize_text_field')) : ''); ?>" />
```

### ⚫ XSS — `framework/WDW_S_Library.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/framework/WDW_S_Library.php
+++ b/framework/WDW_S_Library.php
@@ -428 +428 @@
+    // FIX: esc_html( $_POST['page_number'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" id="page_number" name="page_number" value="<?php echo ((isset($_POST['page_number'])) ? (int) $_POST['page_number'] : 1); ?>" />
```

### ⚫ XSS — `framework/WDW_S_Library.php:429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/framework/WDW_S_Library.php
+++ b/framework/WDW_S_Library.php
@@ -429 +429 @@
+    // FIX: esc_html( $_POST['search_or_not'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" id="search_or_not" name="search_or_not" value="<?php echo ((isset($_POST['search_or_not'])) ? esc_html($_POST['search_or_not']) : ''); ?>"/>
```

### ⚫ XSS — `framework/WDW_S_Library.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/framework/WDW_S_Library.php
+++ b/framework/WDW_S_Library.php
@@ -538 +538 @@
+    // FIX: esc_html( $_POST['page_number'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" id="page_number" name="page_number" value="<?php echo ((isset($_POST['page_number'])) ? (int) $_POST['page_number'] : 1); ?>" />
```

### ⚫ XSS — `framework/WDW_S_Library.php:539` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/framework/WDW_S_Library.php
+++ b/framework/WDW_S_Library.php
@@ -539 +539 @@
+    // FIX: esc_html( $_POST['search_or_not'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" id="search_or_not" name="search_or_not" value="<?php echo ((isset($_POST['search_or_not'])) ? esc_html($_POST['search_or_not']) : ''); ?>"/>
```

---

```
======================================
Round Summary

Target:          slider-wd
Version:         1.2.62
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 20
Root Cause:      ?><div class="wrap<?php echo (isset($_GET['action']) ? ' wd-wrap-ajax' : ''); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
