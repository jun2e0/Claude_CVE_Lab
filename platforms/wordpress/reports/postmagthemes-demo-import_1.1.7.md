# Vulnerability Scan Report — `postmagthemes-demo-import` v1.1.7

- Generated: 2026-07-27 02:48:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `af6f7b23ef22138218dcf17d34a7b006fc7cd6de34aa247578eb924fa1b639f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `inc/Helpers.php:421` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/Helpers.php
+++ b/inc/Helpers.php
@@ -421 +421 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$content_file_info = isset( $_FILES['content_file'] ) ? wp_handle_upload( $_FILES['content_file'], $upload_overrides ) : $file_not_provided_error;
```

### 🟠 FILE_UPLOAD — `inc/Helpers.php:435` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/Helpers.php
+++ b/inc/Helpers.php
@@ -435 +435 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$widget_file_info = isset( $_FILES['widget_file'] ) ? wp_handle_upload( $_FILES['widget_file'], $upload_overrides ) : $file_not_provided_error;
```

### 🟠 FILE_UPLOAD — `inc/Helpers.php:449` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/Helpers.php
+++ b/inc/Helpers.php
@@ -449 +449 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$customizer_file_info = isset( $_FILES['customizer_file'] ) ? wp_handle_upload( $_FILES['customizer_file'], $upload_overrides ) : $file_not_provided_error;
```

---

```
======================================
Round Summary

Target:          postmagthemes-demo-import
Version:         1.1.7
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $content_file_info = isset( $_FILES['content_file'] ) ? wp_handle_upload( $_FILE
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
