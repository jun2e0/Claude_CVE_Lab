# Vulnerability Scan Report — `pressable-automated-migration` v5.88

- Generated: 2026-08-10 01:33:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5c23666d722cf55bfd08ea58f0059c47a19c8b712ec65c37ba3efbacfe322801`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |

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

### 🔶 FILE_UPLOAD — `callback/wings/fs_write.php:332` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in moveUploadedFile (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pressable-automated-migration
Version:         5.88
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if (move_uploaded_file($myfile['tmp_name'], $ofile) === false) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
