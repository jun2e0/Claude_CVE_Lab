# Vulnerability Scan Report — `gd-bbpress-attachments` v4.9.4

- Generated: 2026-07-27 00:51:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `52a2ed825f503266859c73e442e84411308bf6e6bbc6a4c0506eac8e7c16a2a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `code/front.php:144` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/code/front.php
+++ b/code/front.php
@@ -144 +144 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload = wp_handle_upload( $file, $overrides );
```

### 🟡 LFI — `forms/panels.php:42` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/forms/panels.php
+++ b/forms/panels.php
@@ -42 +42 @@
+// FIX: use an allowlist; validate_file($current) and restrict to a known base dir
 <?php include( GDBBPRESSATTACHMENTS_PATH . "forms/tabs/" . esc_attr( $current ) . ".php" ); ?>
```

---

```
======================================
Round Summary

Target:          gd-bbpress-attachments
Version:         4.9.4
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $upload = wp_handle_upload( $file, $overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
