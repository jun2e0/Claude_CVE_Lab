# Vulnerability Scan Report — `sync-basalam` v1.10.3

- Generated: 2026-07-26 08:10:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `142a6a2976c137a34563b292b94398f0cd2d06db047a50e559e5aefe8432f1f1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/Actions/Controller/TicketActions/UploadTicketMediaAjax.php:22` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/Actions/Controller/TicketActions/UploadTicketMediaAjax.php
+++ b/includes/Actions/Controller/TicketActions/UploadTicketMediaAjax.php
@@ -22 +22 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $moveResult = wp_handle_upload($_FILES['file'], ['test_form' => false]);
```

### 🟢 PATH_TRAVERSAL — `includes/Actions/Controller/TicketActions/UploadTicketMediaAjax.php:34` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/Actions/Controller/TicketActions/UploadTicketMediaAjax.php
+++ b/includes/Actions/Controller/TicketActions/UploadTicketMediaAjax.php
@@ -34 +34 @@
+// FIX: sanitize_file_name( basename( $filePath ) ) + base-dir containment check
 @unlink($filePath);
```

---

```
======================================
Round Summary

Target:          sync-basalam
Version:         1.10.3
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $moveResult = wp_handle_upload($_FILES['file'], ['test_form' => false]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
