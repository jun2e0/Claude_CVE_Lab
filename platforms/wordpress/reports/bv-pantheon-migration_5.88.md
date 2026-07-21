# Vulnerability Scan Report — `bv-pantheon-migration` v5.88

- Generated: 2026-07-17 08:30:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bf5b31ed4a156d88e9673e4318877519c0b29fd3fbff674aa2c89150d93db90f`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ FILE_UPLOAD — `callback/wings/fs_write.php:362` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/callback/wings/fs_write.php
+++ b/callback/wings/fs_write.php
@@ -362 +362 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				if (move_uploaded_file($myfile['tmp_name'], $ofile) === false) {
```

---

```
======================================
Round Summary

Target:          bv-pantheon-migration
Version:         5.88
Finding:         file_upload via move_uploaded_file
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if (move_uploaded_file($myfile['tmp_name'], $ofile) === false) {
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
