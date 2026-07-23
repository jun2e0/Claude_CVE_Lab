# Vulnerability Scan Report — `meta-box` v5.13.1

- Generated: 2026-07-23 01:37:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e20247a717dd188ec76be2a4a6dd3a59415119bc7bbb8702cc8f7723a384217b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `inc/fields/file.php:541` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/fields/file.php
+++ b/inc/fields/file.php
@@ -541 +541 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$file_info = wp_handle_upload( $file, $overrides );
```

---

```
======================================
Round Summary

Target:          meta-box
Version:         5.13.1
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $file_info = wp_handle_upload( $file, $overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
