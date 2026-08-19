# Vulnerability Scan Report — `favicon-rotator` v1.3.0

- Generated: 2026-08-19 03:24:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48075eae3481c67a13769a42c02ab3bcc9eb9cec242a1a5c2f98c3ec0598278a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `includes/class.media.php:354` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class.media.php
+++ b/includes/class.media.php
@@ -354 +354 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $id = media_handle_upload( 'async-upload', $post_id );
```

### 🔶 FILE_UPLOAD — `includes/class.media.php:310` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in upload_media (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          favicon-rotator
Version:         1.3.0
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $id = media_handle_upload( 'async-upload', $post_id );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
