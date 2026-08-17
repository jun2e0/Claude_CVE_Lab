# Vulnerability Scan Report — `custom-font-uploader` v2.4.0

- Generated: 2026-08-17 08:55:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `07d4a03ab88fe033fbca5af3d8673c8feb1c130496a3197d754f5fc9685ea510`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `admin/cfup-customfont-settings.php:43` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/cfup-customfont-settings.php
+++ b/admin/cfup-customfont-settings.php
@@ -43 +43 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( move_uploaded_file( $cfup_uploaded_font['tmp_name'], $upload_dir ) ) {
```

---

```
======================================
Round Summary

Target:          custom-font-uploader
Version:         2.4.0
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if ( move_uploaded_file( $cfup_uploaded_font['tmp_name'], $upload_dir ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
