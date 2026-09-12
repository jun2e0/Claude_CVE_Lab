# Vulnerability Scan Report — `drag-drop-featured-image-improved` v2.0

- Generated: 2026-09-12 05:38:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dc07c089d10b31fd7bf3bbed6dd9f868303b56490ad7c8fcb2fdeeca39a9d9a0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `index.php:495` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -495 +495 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$status = wp_handle_upload($file, array(
```

### ⚪ OPTIONS_WRITE — `assets/views/options.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/assets/views/options.php
+++ b/assets/views/options.php
@@ -16 +16 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'drag-drop-post-types', $_POST['post_types'] );
```

### ⚪ OPTIONS_WRITE — `assets/views/options.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/assets/views/options.php
+++ b/assets/views/options.php
@@ -19 +19 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'drag-drop-file-types', $_POST['file_types'] );
```

---

```
======================================
Round Summary

Target:          drag-drop-featured-image-improved
Version:         2.0
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $status = wp_handle_upload($file, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
