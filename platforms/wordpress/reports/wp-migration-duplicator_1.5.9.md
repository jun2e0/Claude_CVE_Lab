# Vulnerability Scan Report — `wp-migration-duplicator` v1.5.9

- Generated: 2026-07-26 15:00:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fa0c25b1fa84191b607e5a991a56ad666afc9376fc45e1b38c6ba61e54ac2d48`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/class-wp-migration-duplicator-admin.php:522` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-migration-duplicator-admin.php
+++ b/admin/class-wp-migration-duplicator-admin.php
@@ -522 +522 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = @fopen($file_path, 'rb');
```

### 🟡 LFI — `admin/class-wp-migration-duplicator-admin.php:591` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-migration-duplicator-admin.php
+++ b/admin/class-wp-migration-duplicator-admin.php
@@ -591 +591 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle=@fopen($file_path, 'rb');
```

### 🟡 SSRF — `admin/modules/backups/backups.php:189` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/backups/backups.php
+++ b/admin/modules/backups/backups.php
@@ -189 +189 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post($this->api_url, array(
```

### 🟡 LFI — `admin/modules/export/export.php:423` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/export/export.php
+++ b/admin/modules/export/export.php
@@ -423 +423 @@
+// FIX: use an allowlist; validate_file($ffp) and restrict to a known base dir
 $ffp = fopen(Wp_Migration_Duplicator::$backup_dir . '/path_details'.$this->export_id.md5($backup_file_name).'.json', "w"); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

### 🟡 LFI — `admin/modules/import/import.php:315` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/import/import.php
+++ b/admin/modules/import/import.php
@@ -315 +315 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($filename, 'r'); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

### 🟡 SSRF — `admin/modules/uninstall-feedback/uninstall-feedback.php:280` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/uninstall-feedback/uninstall-feedback.php
+++ b/admin/modules/uninstall-feedback/uninstall-feedback.php
@@ -280 +280 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post($this->api_url, array(
```

### 🟢 PATH_TRAVERSAL — `admin/modules/import/import.php:1009` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file_chunks_folder)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/admin/modules/import/import.php
+++ b/admin/modules/import/import.php
@@ -1009 +1009 @@
+// FIX: sanitize_file_name( basename( $file_chunks_folder ) ) + base-dir containment check
 if (rename($file_chunks_folder, $file_chunks_folder.'_UNUSED')) { // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename
```

### 🟢 FILE_UPLOAD — `admin/modules/import/import.php:1043` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $post_data/$tmp_file_path)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/admin/modules/import/import.php
+++ b/admin/modules/import/import.php
@@ -1043 +1043 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if (!move_uploaded_file($tmp_file_path, $chunk_file)) { // phpcs:ignore Generic.PHP.ForbiddenFunctions.Found
```

### 🟢 LFI — `admin/modules/import/import.php:1114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/modules/import/import.php
+++ b/admin/modules/import/import.php
@@ -1114 +1114 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 fwrite($fp, file_get_contents($file_chunks_folder.'/'.$fileName.'.part'.$i)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
```

### 🟢 PATH_TRAVERSAL — `admin/modules/import/import.php:1114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/admin/modules/import/import.php
+++ b/admin/modules/import/import.php
@@ -1114 +1114 @@
+// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 fwrite($fp, file_get_contents($file_chunks_folder.'/'.$fileName.'.part'.$i)); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite
```

### 🟢 PATH_TRAVERSAL — `admin/modules/import/import.php:1189` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file_url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/modules/import/import.php
+++ b/admin/modules/import/import.php
@@ -1189 +1189 @@
+// FIX: sanitize_file_name( basename( $file_path ) ) + base-dir containment check
 @unlink($file_path); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_unlink
```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `admin/modules/import/import.php:908` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/admin/modules/import/import.php
+++ b/admin/modules/import/import.php
@@ -908 +908 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					if(@move_uploaded_file($_FILES['wt_mgdp_import_file']['tmp_name'], $file_path))
```

### ⚫ SSRF — `admin/modules/ftp/ftp.php:882` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/modules/ftp/ftp.php
+++ b/admin/modules/ftp/ftp.php
@@ -882 +882 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 curl_setopt($ch, CURLOPT_URL, "ftp://$ftp_server".$ftp_path); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt
```

### ⚫ XSS — `admin/modules/ftp/ftp.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/ftp/ftp.php
+++ b/admin/modules/ftp/ftp.php
@@ -176 +176 @@
+                // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
                 echo json_encode($out);
```

### ⚫ XSS — `admin/modules/ftp/ftp.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/ftp/ftp.php
+++ b/admin/modules/ftp/ftp.php
@@ -187 +187 @@
+            // FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode($out);
```

### ⚫ XSS — `admin/modules/ftp/views/settings.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/ftp/views/settings.php
+++ b/admin/modules/ftp/views/settings.php
@@ -25 +25 @@
+		// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 		<form method="post" action="<?php echo esc_url($_SERVER["REQUEST_URI"]); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.InputNotValidated ?>" id="wt_mgdp_ftp_form">
```

### ⚫ XSS — `admin/modules/googledrive/views/settings.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/googledrive/views/settings.php
+++ b/admin/modules/googledrive/views/settings.php
@@ -19 +19 @@
+// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 <form method="post"  action="<?php echo esc_url($_SERVER["REQUEST_URI"]); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.InputNotValidated ?>" id="wt_mgdp_googledrive">
```

### ⚫ XSS — `admin/modules/import/import.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/modules/import/import.php
+++ b/admin/modules/import/import.php
@@ -107 +107 @@
+			// FIX: esc_html( $file_url )   /* or esc_attr / wp_kses_post depending on context */
 			<button data-file-url="<?php echo esc_attr($file_url); ?>" data-id="<?php echo esc_attr($backup['id_wtmgdp_log']); ?>" title="<?php esc_attr_e('Restore', 'wp-migration-duplicator'); ?>" class="button button-secondary wt_mgdp_restore_backup" style=""><span class="dashicons dashicons-backup" style="margin-top:4px; color: black"></span></button>
```

### ⚫ XSS — `admin/partials/wp-migration-duplicator-admin-display.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wp-migration-duplicator-admin-display.php
+++ b/admin/partials/wp-migration-duplicator-admin-display.php
@@ -53 +53 @@
+        // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
         <form method="post" action="<?php echo esc_url($_SERVER["REQUEST_URI"]); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.InputNotValidated ?>" class="wf_settings_form">
```

### ⚫ XSS — `admin/partials/wp-migration-duplicator-admin-storage-display.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wp-migration-duplicator-admin-storage-display.php
+++ b/admin/partials/wp-migration-duplicator-admin-storage-display.php
@@ -44 +44 @@
+        // FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
         <form method="post" action="<?php echo esc_url($_SERVER["REQUEST_URI"]); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.InputNotValidated ?>" class="wf_settings_form">
```

---

```
======================================
Round Summary

Target:          wp-migration-duplicator
Version:         1.5.9
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 9
Root Cause:      $fp = @fopen($file_path, 'rb');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
