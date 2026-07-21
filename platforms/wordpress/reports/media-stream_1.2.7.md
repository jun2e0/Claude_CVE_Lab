# Vulnerability Scan Report — `media-stream` v1.2.7

- Generated: 2026-07-18 02:03:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `229ade27146541456dbeaf4decf9e8fead638f92db01b2e22bb857e939c645c2`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `app/AjaxController.php:307` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/AjaxController.php
+++ b/app/AjaxController.php
@@ -307 +307 @@
+// FIX: wp_http_validate_url( $api_response ) + host allowlist before the request
 $api_response = wp_remote_get($video_bny_url, [
```

### 🟡 SSRF — `app/AjaxController.php:460` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/AjaxController.php
+++ b/app/AjaxController.php
@@ -460 +460 @@
+// FIX: wp_http_validate_url( $new_lib_resp ) + host allowlist before the request
 $new_lib_resp = wp_remote_post('https://api.bunny.net/videolibrary', [
```

### 🟡 SSRF — `views/dashboard.php:73` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/dashboard.php
+++ b/views/dashboard.php
@@ -73 +73 @@
+// FIX: wp_http_validate_url( $wpms_user_data ) + host allowlist before the request
 $wpms_user_data = wp_remote_get('https://api.bunny.net/user', [
```

### 🟡 SSRF — `views/dashboard.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/dashboard.php
+++ b/views/dashboard.php
@@ -86 +86 @@
+// FIX: wp_http_validate_url( $wpms_response ) + host allowlist before the request
 $wpms_response = wp_remote_get('https://api.bunny.net/videolibrary', [
```

### 🔵 FILE_UPLOAD — `app/AjaxController.php:395` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/app/AjaxController.php
+++ b/app/AjaxController.php
@@ -395 +395 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 if (move_uploaded_file($file["tmp_name"], $new_path)) {
```

---

```
======================================
Round Summary

Target:          media-stream
Version:         1.2.7
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $api_response = wp_remote_get($video_bny_url, [
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
