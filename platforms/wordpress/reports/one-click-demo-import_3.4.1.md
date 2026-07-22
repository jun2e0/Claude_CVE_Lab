# Vulnerability Scan Report — `one-click-demo-import` v3.4.1

- Generated: 2026-07-22 11:43:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7351e275d18c31af4df25f391081185bd5ba60f9f71a7c41ef485071b3a1519c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `inc/Helpers.php:470` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/Helpers.php
+++ b/inc/Helpers.php
@@ -470 +470 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['content_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `inc/Helpers.php:474` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/Helpers.php
+++ b/inc/Helpers.php
@@ -474 +474 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['widget_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `inc/Helpers.php:478` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/Helpers.php
+++ b/inc/Helpers.php
@@ -478 +478 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['customizer_file'], $upload_overrides ) :
```

### 🟠 FILE_UPLOAD — `inc/Helpers.php:482` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/Helpers.php
+++ b/inc/Helpers.php
@@ -482 +482 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			wp_handle_upload( $_FILES['redux_file'], $upload_overrides ) :
```

## Cross-verified false positives

### ⚫ XSS — `views/import.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/import.php
+++ b/views/import.php
@@ -35 +35 @@
+									// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 									<p><?php echo wp_kses_post( $this->import_files[ $_GET['import'] ]['import_notice'] ); ?></p>
```

---

```
======================================
Round Summary

Target:          one-click-demo-import
Version:         3.4.1
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      wp_handle_upload( $_FILES['content_file'], $upload_overrides ) :
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
