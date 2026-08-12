# Vulnerability Scan Report — `google-maps-easy` v1.14.2

- Generated: 2026-08-12 02:04:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f035f3fefcb44be3f5ec9ee8745227e7225a03ad004d0ffc6b41f3a4ae2ae9be`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |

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

### 🔶 FILE_UPLOAD — `classes/fileuploader.php:99` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in upload (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          google-maps-easy
Version:         1.14.2
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $upload = wp_handle_upload($file, ['test_form' => false]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
