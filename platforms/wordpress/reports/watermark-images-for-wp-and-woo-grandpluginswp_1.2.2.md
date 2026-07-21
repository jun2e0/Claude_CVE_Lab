# Vulnerability Scan Report — `watermark-images-for-wp-and-woo-grandpluginswp` v1.2.2

- Generated: 2026-07-18 03:38:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e9804583fe244c9c2421c3b9710d259dbb69baa314c11c29aa1efedcb46fff92`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `includes/Settings.php:282` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/Settings.php
+++ b/includes/Settings.php
@@ -282 +282 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$moved_new_file = @move_uploaded_file( $font_file['tmp_name'], $new_font_file ); // phpcs:ignore Generic.PHP.ForbiddenFunctions.Found, WordPress.PHP.NoSilencedErrors.Discouraged
```

---

```
======================================
Round Summary

Target:          watermark-images-for-wp-and-woo-grandpluginswp
Version:         1.2.2
Finding:         file_upload via move_uploaded_file
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $moved_new_file = @move_uploaded_file( $font_file['tmp_name'], $new_font_file );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
