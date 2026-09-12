# Vulnerability Scan Report — `easy-upload-files-during-checkout` v3.0.4

- Generated: 2026-09-12 05:36:56Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e84f3b82d8f9ed682a9853ed2681d274243f002a6186fd9d9fbdc4a4b108aaed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟡 LFI — `inc/functions.php:1540` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/functions.php
+++ b/inc/functions.php
@@ -1540 +1540 @@
+// FIX: use an allowlist; validate_file($file_url) and restrict to a known base dir
 readfile("{$file_url}");
```

### 🟢 FILE_UPLOAD — `inc/functions.php:1014` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/inc/functions.php
+++ b/inc/functions.php
@@ -1014 +1014 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment( $attachment, $filename, $eufdc_parent_post_id );
```

### 🔵 LFI — `inc/functions.php:866` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/functions.php
+++ b/inc/functions.php
@@ -866 +866 @@
+						// FIX: use an allowlist; validate_file($uploadedfile['tmp_name']) and restrict to a known base dir
 						if (preg_match('/<(script|html|!doctype|onerror|onload)/i', file_get_contents($uploadedfile['tmp_name'], false, null, 0, 512))) {
```

### 🔵 FILE_UPLOAD — `inc/functions.php:895` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/functions.php
+++ b/inc/functions.php
@@ -895 +895 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						$movefile = wp_handle_upload( $uploadedfile, $upload_overrides );
```

### 🔶 SQL_INJECTION — `index.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $res reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `inc/functions.php:920` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches move_uploaded_file, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/functions.php
+++ b/inc/functions.php
@@ -920 +920 @@
+								// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 								$target_file_status = @move_uploaded_file($uploadedfile['tmp_name'], $target_file);
```

### ⚫ XSS — `admin/ufdc-settings.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ufdc-settings.php
+++ b/admin/ufdc-settings.php
@@ -157 +157 @@
+        	// FIX: esc_html( $_GET['t'] )   /* or esc_attr / wp_kses_post depending on context */
         	<input type="hidden" name="eufdc_tn" value="<?php echo isset($_GET['t'])?esc_attr($_GET['t']):'0'; ?>" />
```

### ⚫ XSS — `admin/ufdc-settings.php:361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ufdc-settings.php
+++ b/admin/ufdc-settings.php
@@ -361 +361 @@
-		$('.eufdc_settings_div .nav-tab-wrapper .nav-tab:nth-child(<?php echo esc_attr($_POST['eufdc_tn'])+1; ?>)').click();		
+		// FIX: esc_html( $_POST['eufdc_tn'] )   /* or esc_attr / wp_kses_post depending on context */
+		$('.eufdc_settings_div .nav-tab-wrapper .nav-tab:nth-child(<?php echo esc_attr($_POST['eufdc_tn'])+1; ?>)').click();
```

### ⚫ XSS — `admin/ufdc-settings.php:1138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ufdc-settings.php
+++ b/admin/ufdc-settings.php
@@ -1138 +1138 @@
+        // FIX: esc_html( $_GET['t'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="eufdc_tn" value="<?php echo isset($_GET['t'])?esc_attr($_GET['t']):'0'; ?>" />
```

### ⚫ XSS — `admin/ufdc-settings.php:1216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ufdc-settings.php
+++ b/admin/ufdc-settings.php
@@ -1216 +1216 @@
+        // FIX: esc_html( $_GET['t'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="eufdc_tn" value="<?php echo isset($_GET['t'])?esc_attr($_GET['t']):'0'; ?>" />
```

### ⚫ XSS — `admin/ufdc-settings.php:1273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/ufdc-settings.php
+++ b/admin/ufdc-settings.php
@@ -1273 +1273 @@
+        // FIX: esc_html( $_GET['t'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="eufdc_tn" value="<?php echo isset($_GET['t'])?esc_attr($_GET['t']):'0'; ?>" />
```

### ⚫ XSS — `inc/functions.php:1185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions.php
+++ b/inc/functions.php
@@ -1185 +1185 @@
+				// FIX: esc_html( $upload_count )   /* or esc_attr / wp_kses_post depending on context */
 				echo wp_kses_post($upload_count?$ret:'');
```

### ⚫ XSS — `inc/functions.php:1270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions.php
+++ b/inc/functions.php
@@ -1270 +1270 @@
+			// FIX: esc_html( $upload_count_outer )   /* or esc_attr / wp_kses_post depending on context */
 			echo $upload_count_outer?wp_kses_post($ret):'';
```

### ⚫ XSS — `inc/functions.php:2083` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/functions.php
+++ b/inc/functions.php
@@ -2083 +2083 @@
+		// FIX: esc_html( $ret )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode($ret);exit;
```

---

```
======================================
Round Summary

Target:          easy-upload-files-during-checkout
Version:         3.0.4
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 9
Root Cause:      readfile("{$file_url}");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
