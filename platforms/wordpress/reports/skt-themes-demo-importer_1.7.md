# Vulnerability Scan Report — `skt-themes-demo-importer` v1.7

- Generated: 2026-08-10 11:04:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5974b1374e65d356e30f690f174a762fc3f07b7f696bd79dbd3fc72cf63ad2e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 2 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `inc/class-skt-helpers.php:502` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/class-skt-helpers.php
+++ b/inc/class-skt-helpers.php
@@ -502 +502 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$content_file_info     = wp_handle_upload( $_FILES['content_file'], $upload_overrides );
```

### 🟠 FILE_UPLOAD — `inc/class-skt-helpers.php:503` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/class-skt-helpers.php
+++ b/inc/class-skt-helpers.php
@@ -503 +503 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$widget_file_info      = wp_handle_upload( $_FILES['widget_file'], $upload_overrides );
```

### 🟠 FILE_UPLOAD — `inc/class-skt-helpers.php:504` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/class-skt-helpers.php
+++ b/inc/class-skt-helpers.php
@@ -504 +504 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$customizer_file_info  = wp_handle_upload( $_FILES['customizer_file'], $upload_overrides );
```

### 🔶 FILE_UPLOAD — `inc/class-skt-helpers.php:490` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `TEST_TYPE=false`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: TEST_TYPE=false in process_uploaded_files (reach=AJAX-AUTH) - core mime check disabled

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `inc/class-skt-helpers.php:490` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in process_uploaded_files (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          skt-themes-demo-importer
Version:         1.7
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $content_file_info     = wp_handle_upload( $_FILES['content_file'], $upload_over
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
