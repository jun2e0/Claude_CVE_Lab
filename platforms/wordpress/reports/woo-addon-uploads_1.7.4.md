# Vulnerability Scan Report — `woo-addon-uploads` v1.7.4

- Generated: 2026-07-27 05:19:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `64fc86e42a89c01c7bb01958745f26d70ff9b186229ba5e3a91171c824696a32`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `includes/class-wau-front-end.php:203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_sideload

**Suggested fix (diff):**

```diff
--- a/includes/class-wau-front-end.php
+++ b/includes/class-wau-front-end.php
@@ -203 +203 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $uploaded_file    = wp_handle_sideload( $file, $upload_overrides );
```

---

```
======================================
Round Summary

Target:          woo-addon-uploads
Version:         1.7.4
Finding:         file_upload via wp_handle_sideload
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $uploaded_file    = wp_handle_sideload( $file, $upload_overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
