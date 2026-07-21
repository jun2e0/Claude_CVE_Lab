# Vulnerability Scan Report — `digital-license-manager` v1.8.4

- Generated: 2026-07-17 16:12:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8ecbac7e02bd32d9b493036e954f537f99c8848c6ce6b76e20ab644aebb44449`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ FILE_UPLOAD — `includes/Controllers/Licenses.php:363` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Controllers/Licenses.php
+++ b/includes/Controllers/Licenses.php
@@ -363 +363 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( ! move_uploaded_file( $fileName, $filePath ) ) {
```

## Cross-verified false positives

### ⚫ XSS — `templates/admin/generators/page-edit.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/generators/page-edit.php
+++ b/templates/admin/generators/page-edit.php
@@ -58 +58 @@
+            // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="id" value="<?php echo isset( $_GET['id'] ) ? esc_html( absint( $_GET['id'] ) ) : ''; ?>">
```

---

```
======================================
Round Summary

Target:          digital-license-manager
Version:         1.8.4
Finding:         file_upload via move_uploaded_file
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      if ( ! move_uploaded_file( $fileName, $filePath ) ) {
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
