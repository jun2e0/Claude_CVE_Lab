# Vulnerability Scan Report — `meta-box` v5.14.0

- Generated: 2026-07-31 01:01:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `27ee86db02d4d7018e1c87c8260729e732aeaf0b7dd85f1bc58248c459a72312`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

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
Version:         5.14.0
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $file_info = wp_handle_upload( $file, $overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
