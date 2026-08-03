# Vulnerability Scan Report — `formgent` v1.11.0

- Generated: 2026-08-03 07:39:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ba5a2341711df8cde63bed8450631d9fba038cbbf3bf2bf7d73485cd73189bce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `app/Http/Controllers/Admin/PdfResourcesController.php:75` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/Admin/PdfResourcesController.php
+++ b/app/Http/Controllers/Admin/PdfResourcesController.php
@@ -75 +75 @@
+// FIX: sanitize_file_name( basename( $zip_file ) ) + base-dir containment check
 unlink( $zip_file );
```

### 🟢 FILE_DELETE — `app/Http/Controllers/Admin/PdfResourcesController.php:75` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/Admin/PdfResourcesController.php
+++ b/app/Http/Controllers/Admin/PdfResourcesController.php
@@ -75 +75 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink( $zip_file );
```

### 🟢 FILE_UPLOAD — `app/Http/Controllers/Admin/TemplateController.php:84` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/Admin/TemplateController.php
+++ b/app/Http/Controllers/Admin/TemplateController.php
@@ -84 +84 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $id = wp_insert_attachment( $attachment, $upload['file'] );
```

### 🟢 FILE_DELETE — `app/Http/Controllers/AttachmentController.php:87` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/AttachmentController.php
+++ b/app/Http/Controllers/AttachmentController.php
@@ -87 +87 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $file_path );
```

---

```
======================================
Round Summary

Target:          formgent
Version:         1.11.0
Finding:         path_traversal via unlink
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      unlink( $zip_file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
