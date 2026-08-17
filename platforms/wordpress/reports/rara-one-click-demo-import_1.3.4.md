# Vulnerability Scan Report — `rara-one-click-demo-import` v1.3.4

- Generated: 2026-08-17 05:25:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e282228e54b9632b4e2d13a0057cb59ff38b700a7685cb12764041308fef2adc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 6 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/class-rrdi-helpers.php:502` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/class-rrdi-helpers.php
+++ b/includes/class-rrdi-helpers.php
@@ -502 +502 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$content_file_info     = wp_handle_upload( $_FILES['content_file'], $upload_overrides );
```

### 🟠 FILE_UPLOAD — `includes/class-rrdi-helpers.php:503` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/class-rrdi-helpers.php
+++ b/includes/class-rrdi-helpers.php
@@ -503 +503 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$widget_file_info      = wp_handle_upload( $_FILES['widget_file'], $upload_overrides );
```

### 🟠 FILE_UPLOAD — `includes/class-rrdi-helpers.php:504` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [interprocedural (param $uploaded_files)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/class-rrdi-helpers.php
+++ b/includes/class-rrdi-helpers.php
@@ -504 +504 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$customizer_file_info  = wp_handle_upload( $_FILES['customizer_file'], $upload_overrides );
```

### 🔶 FILE_UPLOAD — `includes/class-rrdi-helpers.php:490` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `TEST_TYPE=false`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: TEST_TYPE=false in process_uploaded_files (reach=AJAX-AUTH) - core mime check disabled

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/class-rrdi-helpers.php:490` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in process_uploaded_files (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/extras/class-wxr-importer.php:963` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_wxr_import_menu_item, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/extras/class-wxr-importer.php:972` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_wxr_import_menu_item, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/extras/class-wxr-importer.php:999` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_menu_item_object_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/extras/class-wxr-importer.php:1925` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_menu_item_object_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          rara-one-click-demo-import
Version:         1.3.4
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      $content_file_info     = wp_handle_upload( $_FILES['content_file'], $upload_over
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
