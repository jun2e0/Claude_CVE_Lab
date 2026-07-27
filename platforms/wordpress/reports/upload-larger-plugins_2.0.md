# Vulnerability Scan Report — `upload-larger-plugins` v2.0

- Generated: 2026-07-27 12:09:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `43f41ce0534921ced348a5ee141b4837e7493840f23967e9395545f46fa3caa3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `upload-larger-plugins.php:228` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/upload-larger-plugins.php
+++ b/upload-larger-plugins.php
@@ -228 +228 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $status = wp_handle_upload(
```

### 🟢 PATH_TRAVERSAL — `upload-larger-plugins.php:271` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/upload-larger-plugins.php
+++ b/upload-larger-plugins.php
@@ -271 +271 @@
+// FIX: sanitize_file_name( basename( $status['file'] ) ) + base-dir containment check
 @unlink($status['file']);
```

### 🔵 PATH_TRAVERSAL — `upload-larger-plugins.php:246` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches rename, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/upload-larger-plugins.php
+++ b/upload-larger-plugins.php
@@ -246 +246 @@
+			// FIX: sanitize_file_name( basename( $status['file'] ) ) + base-dir containment check
 			rename($status['file'], $upload_dir.'/'.$final_file.'.'.$_POST['chunk'].'.zip.tmp'); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- already known to contain no slash
```

---

```
======================================
Round Summary

Target:          upload-larger-plugins
Version:         2.0
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $status = wp_handle_upload(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
