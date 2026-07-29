# Vulnerability Scan Report — `migrate-guru` v6.28

- Generated: 2026-07-29 10:12:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5926e46f4e358356475b72577674f94cccebaa39be130a1a8c35330ada792fa2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `callback/wings/fs_write.php:366` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/callback/wings/fs_write.php
+++ b/callback/wings/fs_write.php
@@ -366 +366 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				if (move_uploaded_file($myfile['tmp_name'], $ofile) === false) {
```

### 🟡 SSRF — `wp_admin.php:342` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp_admin.php
+++ b/wp_admin.php
@@ -342 +342 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, array(
```

---

```
======================================
Round Summary

Target:          migrate-guru
Version:         6.28
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if (move_uploaded_file($myfile['tmp_name'], $ofile) === false) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
