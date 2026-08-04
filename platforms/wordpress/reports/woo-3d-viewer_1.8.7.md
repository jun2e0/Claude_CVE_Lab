# Vulnerability Scan Report — `woo-3d-viewer` v1.8.7

- Generated: 2026-08-04 01:06:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `200bd293528312d44cc6a68fa2acbd43189030c9d4a423c4857f328a4139888c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `includes/woo3dv-functions.php:1123` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/woo3dv-functions.php
+++ b/includes/woo3dv-functions.php
@@ -1123 +1123 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $movefile = wp_handle_upload( $uploadedfile, $upload_overrides );
```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `includes/woo3dv-functions.php:442` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches file_put_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/woo3dv-functions.php
+++ b/includes/woo3dv-functions.php
@@ -442 +442 @@
+		// FIX: sanitize_file_name( basename( $file_path ) ) + base-dir containment check
 		file_put_contents( $file_path, $file_data, FILE_APPEND );
```

---

```
======================================
Round Summary

Target:          woo-3d-viewer
Version:         1.8.7
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $movefile = wp_handle_upload( $uploadedfile, $upload_overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
