# Vulnerability Scan Report — `wallet-up` v5.7.13

- Generated: 2026-07-18 02:10:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c457d31f89e04827084c16553ea54d35392822c9c2784c69146ad93d61deea3f`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🟡 LFI — `src/API/QRCodeEndpoint.php:514` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/API/QRCodeEndpoint.php
+++ b/src/API/QRCodeEndpoint.php
@@ -514 +514 @@
+// FIX: use an allowlist; validate_file($processedLogo) and restrict to a known base dir
 $processedLogo = base64_encode(file_get_contents($processedLogoPath));
```

### 🟡 SSRF — `src/Core/Admin/AdminManager.php:1382` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Core/Admin/AdminManager.php
+++ b/src/Core/Admin/AdminManager.php
@@ -1382 +1382 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($backendUrl . '/api/merchant/verify', [
```

### 🟡 SSRF — `src/Core/Admin/AdminManager.php:1419` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Core/Admin/AdminManager.php
+++ b/src/Core/Admin/AdminManager.php
@@ -1419 +1419 @@
+// FIX: wp_http_validate_url( $backendUrl ) + host allowlist before the request
 wp_remote_post($backendUrl . '/api/merchant/verify', [
```

### 🔵 LFI — `src/Plugin.php:1436` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Plugin.php
+++ b/src/Plugin.php
@@ -1436 +1436 @@
+            // FIX: use an allowlist; validate_file($svg_content) and restrict to a known base dir
             $svg_content = file_get_contents($file['tmp_name']);
```

### 🔵 FILE_UPLOAD — `src/Plugin.php:1456` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Plugin.php
+++ b/src/Plugin.php
@@ -1456 +1456 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (!wp_is_writable($temp_dir) || !move_uploaded_file($file['tmp_name'], $filepath)) { // phpcs:ignore Generic.PHP.ForbiddenFunctions.Found -- WordPress wp_handle_upload() not applicable for non-standard upload directories.
```

### 🔵 FILE_UPLOAD — `src/Plugin.php:1456` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Plugin.php
+++ b/src/Plugin.php
@@ -1456 +1456 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (!wp_is_writable($temp_dir) || !move_uploaded_file($file['tmp_name'], $filepath)) { // phpcs:ignore Generic.PHP.ForbiddenFunctions.Found -- WordPress wp_handle_upload() not applicable for non-standard upload directories.
```

---

```
======================================
Round Summary

Target:          wallet-up
Version:         5.7.13
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $processedLogo = base64_encode(file_get_contents($processedLogoPath));
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
