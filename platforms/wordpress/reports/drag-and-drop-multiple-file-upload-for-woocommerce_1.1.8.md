# Vulnerability Scan Report — `drag-and-drop-multiple-file-upload-for-woocommerce` v1.1.8

- Generated: 2026-07-26 04:40:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cb620adeebf0097aa0bf6b7ce7407324b201eb814c3aa7e51112ada871284cd9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `inc/class-dnd-upload-wc.php:538` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/class-dnd-upload-wc.php
+++ b/inc/class-dnd-upload-wc.php
@@ -538 +538 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			if ( false === move_uploaded_file( $file['tmp_name'], $new_file ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions/functions-dnd-upload-wc.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dnd_wc_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dndmfu_wc_notice_dismissal() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          drag-and-drop-multiple-file-upload-for-woocommerce
Version:         1.1.8
Finding:         file_upload via move_uploaded_file
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      if ( false === move_uploaded_file( $file['tmp_name'], $new_file ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
