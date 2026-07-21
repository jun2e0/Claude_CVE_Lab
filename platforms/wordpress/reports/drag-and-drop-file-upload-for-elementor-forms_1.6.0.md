# Vulnerability Scan Report — `drag-and-drop-file-upload-for-elementor-forms` v1.6.0

- Generated: 2026-07-17 08:26:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f56444b3b47597ed829331e5ca64855ffff265d137e9d748ec143689eb475da`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `fields/file_upload.php:870` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/fields/file_upload.php
+++ b/fields/file_upload.php
@@ -870 +870 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$move_new_file = Plugin::instance()->php_api->move_uploaded_file($file['tmp_name'], $new_file);
```

### 🔵 FILE_UPLOAD — `fields/file_upload.php:894` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/fields/file_upload.php
+++ b/fields/file_upload.php
@@ -894 +894 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$movefile = wp_handle_upload($file, $upload_overrides);
```

### ⚪ PATH_TRAVERSAL — `fields/file_upload.php:473` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/fields/file_upload.php
+++ b/fields/file_upload.php
@@ -473 +473 @@
+				// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 				@file_put_contents(trailingslashit($path) . $file['file'], $content);
```

### ⚪ PATH_TRAVERSAL — `fields/file_upload.php:536` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/fields/file_upload.php
+++ b/fields/file_upload.php
@@ -536 +536 @@
+				// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 				@file_put_contents(trailingslashit($path) . $file['file'], $content);
```

---

```
======================================
Round Summary

Target:          drag-and-drop-file-upload-for-elementor-forms
Version:         1.6.0
Finding:         file_upload via move_uploaded_file
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $move_new_file = Plugin::instance()->php_api->move_uploaded_file($file['tmp_name
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
