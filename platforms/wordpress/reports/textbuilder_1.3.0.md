# Vulnerability Scan Report — `textbuilder` v1.3.0

- Generated: 2026-07-29 04:31:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1004164597d90fa7f9df139226bcea712692d97dbf854de4c70167d85452547d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `Includes/Api/PostsController.php:124` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_attachment with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/Includes/Api/PostsController.php
+++ b/Includes/Api/PostsController.php
@@ -124 +124 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $id = wp_insert_attachment( wp_slash( (array) $attachment ), $file, 0, true, false );
```

---

```
======================================
Round Summary

Target:          textbuilder
Version:         1.3.0
Finding:         file_upload via wp_insert_attachment
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $id = wp_insert_attachment( wp_slash( (array) $attachment ), $file, 0, true, fal
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
