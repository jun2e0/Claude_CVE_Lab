# Vulnerability Scan Report — `draftseo-ai` v1.3.6

- Generated: 2026-07-29 23:17:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `acdfacb938bd93b352d19e6c73d3cb32f882449434c60ab3ecb31053671d80ba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `admin/settings-page.php:42` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/settings-page.php
+++ b/admin/settings-page.php
@@ -42 +42 @@
+// FIX: wp_http_validate_url( $draftseo_response ) + host allowlist before the request
 $draftseo_response = wp_remote_post( $draftseo_exchange_url, array(
```

### 🟢 FILE_UPLOAD — `includes/images/class-image-importer.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $post_id)]: taint reaches media_handle_sideload

**Suggested fix (diff):**

```diff
--- a/includes/images/class-image-importer.php
+++ b/includes/images/class-image-importer.php
@@ -69 +69 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_sideload($file_array, $post_id, $title);
```

---

```
======================================
Round Summary

Target:          draftseo-ai
Version:         1.3.6
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $draftseo_response = wp_remote_post( $draftseo_exchange_url, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
