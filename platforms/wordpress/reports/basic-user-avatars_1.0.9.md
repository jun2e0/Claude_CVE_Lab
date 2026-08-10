# Vulnerability Scan Report — `basic-user-avatars` v1.0.9

- Generated: 2026-08-10 10:43:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9f772830292dc81363e04d0d83ca29430cf288cb416ee2eee56c949b55cd241f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `init.php:355` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/init.php
+++ b/init.php
@@ -355 +355 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$avatar = wp_handle_upload( $_FILES['basic-user-avatar'], array( 'mimes' => $mimes, 'test_form' => false, 'unique_filename_callback' => array( $this, 'unique_filename_callback' ) ) );
```

---

```
======================================
Round Summary

Target:          basic-user-avatars
Version:         1.0.9
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $avatar = wp_handle_upload( $_FILES['basic-user-avatar'], array( 'mimes' => $mim
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
