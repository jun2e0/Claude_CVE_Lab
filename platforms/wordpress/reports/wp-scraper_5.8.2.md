# Vulnerability Scan Report — `wp-scraper` v5.8.2

- Generated: 2026-12-10 10:02:53Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `22538658d6e4d80feb7f0bedbf703d37dc77dd4724a8a6d1eaedc23f680f36bd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `wp-scraper.php:591` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-scraper.php
+++ b/wp-scraper.php
@@ -591 +591 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $imageId = media_handle_sideload( $file_array, $postId, '');
```

### 🟡 FILE_UPLOAD — `wp-scraper.php:643` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-scraper.php
+++ b/wp-scraper.php
@@ -643 +643 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $imageId = media_handle_sideload( $file_array, $postId, '');
```

### 🟡 SSRF — `wp-scraper.php:794` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-scraper.php
+++ b/wp-scraper.php
@@ -794 +794 @@
+// FIX: wp_http_validate_url( $head ) + host allowlist before the request
 $head = wp_remote_request( $current_url, [
```

### 🔶 FILE_UPLOAD — `wp-scraper.php:406` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in wp_scraper_add_content (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-scraper
Version:         5.8.2
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $imageId = media_handle_sideload( $file_array, $postId, '');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
