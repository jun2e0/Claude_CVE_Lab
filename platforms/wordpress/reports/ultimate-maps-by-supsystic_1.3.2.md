# Vulnerability Scan Report — `ultimate-maps-by-supsystic` v1.3.2

- Generated: 2026-07-29 06:10:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10f74700bbb25d6b28263cf9cb82241f2f2a14e5a75481e47c3baee5c38e8772`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `classes/fileuploader.php:108` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/classes/fileuploader.php
+++ b/classes/fileuploader.php
@@ -108 +108 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $upload = wp_handle_upload($file, ['test_form' => false]);
```

---

```
======================================
Round Summary

Target:          ultimate-maps-by-supsystic
Version:         1.3.2
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $upload = wp_handle_upload($file, ['test_form' => false]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
