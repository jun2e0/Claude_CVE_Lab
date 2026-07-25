# Vulnerability Scan Report — `wpcom-migration` v5.88

- Generated: 2026-07-25 03:04:37Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `8540d64d0102eaec61522d2d481f42263c141a69954c4b1145c0cf00c6b53be0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `callback/wings/fs_write.php:362` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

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

Target:          wpcom-migration
Version:         5.88
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if (move_uploaded_file($myfile['tmp_name'], $ofile) === false) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
