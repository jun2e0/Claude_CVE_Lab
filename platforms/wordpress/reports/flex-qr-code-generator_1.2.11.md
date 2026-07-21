# Vulnerability Scan Report — `flex-qr-code-generator` v1.2.11

- Generated: 2026-07-18 01:57:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `340e24ca5d33f79b3ebb103053516670334f6d92b1d4a728f7ed06041358ce37`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### ⚪ FILE_UPLOAD — `qr-code-generator.php:304` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/qr-code-generator.php
+++ b/qr-code-generator.php
@@ -304 +304 @@
+      // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
       $uploaded = wp_handle_upload($_FILES['logo'], $upload_overrides);
```

### ⚪ FILE_UPLOAD — `qr-code-generator.php:321` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/qr-code-generator.php
+++ b/qr-code-generator.php
@@ -321 +321 @@
+      // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
       $uploaded_qr = wp_handle_upload($_FILES['qr_image'], $upload_overrides);
```

### ⚪ FILE_UPLOAD — `qr-code-generator.php:443` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/qr-code-generator.php
+++ b/qr-code-generator.php
@@ -443 +443 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $uploaded = wp_handle_upload($_FILES['logo'], $upload_overrides);
```

### ⚪ FILE_UPLOAD — `qr-code-generator.php:479` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/qr-code-generator.php
+++ b/qr-code-generator.php
@@ -479 +479 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $uploaded_qr = wp_handle_upload($_FILES['qr_image'], $upload_overrides);
```

---

```
======================================
Round Summary

Target:          flex-qr-code-generator
Version:         1.2.11
Finding:         file_upload via wp_handle_upload
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $uploaded = wp_handle_upload($_FILES['logo'], $upload_overrides);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
