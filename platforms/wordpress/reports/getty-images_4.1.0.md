# Vulnerability Scan Report — `getty-images` v4.1.0

- Generated: 2026-08-04 05:26:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a05f4efb623f81439853c9f1530e44db3693f33436e31449edf0927155fca8e8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `getty-images.php:774` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/getty-images.php
+++ b/getty-images.php
@@ -774 +774 @@
+        // FIX: wp_http_validate_url( $request ) + host allowlist before the request
         $request = function_exists('vip_safe_wp_remote_get') ? vip_safe_wp_remote_get($url) : wp_remote_get($url);
```

### 🟡 FILE_UPLOAD — `getty-images.php:666` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/getty-images.php
+++ b/getty-images.php
@@ -666 +666 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_sideload($file_array, 0);
```

---

```
======================================
Round Summary

Target:          getty-images
Version:         4.1.0
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $request = function_exists('vip_safe_wp_remote_get') ? vip_safe_wp_remote_get($u
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
