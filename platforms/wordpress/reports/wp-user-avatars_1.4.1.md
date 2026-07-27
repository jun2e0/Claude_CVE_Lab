# Vulnerability Scan Report — `wp-user-avatars` v1.4.1

- Generated: 2026-07-27 05:45:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `35f36492d1ed7eb6cb216bc0b85f89749252b9cf689e25671d07c52b452a7a8a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `wp-user-avatars/includes/common.php:56` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-user-avatars/includes/common.php
+++ b/wp-user-avatars/includes/common.php
@@ -56 +56 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$avatar = wp_handle_upload( $_FILES['wp-user-avatars'], array(
```

---

```
======================================
Round Summary

Target:          wp-user-avatars
Version:         1.4.1
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $avatar = wp_handle_upload( $_FILES['wp-user-avatars'], array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
