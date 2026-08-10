# Vulnerability Scan Report — `simple-back-to-top` v1.0

- Generated: 2026-08-10 04:17:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ba6a3610c5d8d57af31f97f44edc9207f5403d4dd82ef7058675dcf4dc011fbb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🔵 LFI — `6.0/options.php:17` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/6.0/options.php
+++ b/6.0/options.php
@@ -17 +17 @@
+ 			// FIX: use an allowlist; validate_file($upload) and restrict to a known base dir
  			$upload = wp_upload_bits($_FILES['sbtt_attachment']['name'], null, file_get_contents($_FILES['sbtt_attachment']['tmp_name']));
```

### 🔵 FILE_UPLOAD — `6.0/options.php:17` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 2 engines agree input reaches wp_upload_bits, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/6.0/options.php
+++ b/6.0/options.php
@@ -17 +17 @@
+ 			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
  			$upload = wp_upload_bits($_FILES['sbtt_attachment']['name'], null, file_get_contents($_FILES['sbtt_attachment']['tmp_name']));
```

### 🔵 LFI — `options.php:17` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -17 +17 @@
+ 			// FIX: use an allowlist; validate_file($upload) and restrict to a known base dir
  			$upload = wp_upload_bits($_FILES['sbtt_attachment']['name'], null, file_get_contents($_FILES['sbtt_attachment']['tmp_name']));
```

### 🔵 FILE_UPLOAD — `options.php:17` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 2 engines agree input reaches wp_upload_bits, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -17 +17 @@
+ 			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
  			$upload = wp_upload_bits($_FILES['sbtt_attachment']['name'], null, file_get_contents($_FILES['sbtt_attachment']['tmp_name']));
```

---

```
======================================
Round Summary

Target:          simple-back-to-top
Version:         1.0
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $upload = wp_upload_bits($_FILES['sbtt_attachment']['name'], null, file_get_cont
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
