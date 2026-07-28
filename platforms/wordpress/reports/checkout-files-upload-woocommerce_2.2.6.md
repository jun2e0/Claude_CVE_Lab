# Vulnerability Scan Report — `checkout-files-upload-woocommerce` v2.2.6

- Generated: 2026-07-28 01:32:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6f137eb0c02ddaf647ec06c01c46bfe2d573384033133946d4e8984c4920be19`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/class-alg-wc-checkout-files-upload.php:1072` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-alg-wc-checkout-files-upload.php
+++ b/includes/class-alg-wc-checkout-files-upload.php
@@ -1072 +1072 @@
+// FIX: use an allowlist; validate_file($tmp_file_name) and restrict to a known base dir
 readfile( $tmp_file_name );
```

### 🟡 LFI — `includes/class-alg-wc-checkout-files-upload.php:1133` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-alg-wc-checkout-files-upload.php
+++ b/includes/class-alg-wc-checkout-files-upload.php
@@ -1133 +1133 @@
+// FIX: use an allowlist; validate_file($tmp_file_name) and restrict to a known base dir
 readfile( $tmp_file_name );
```

### 🔵 FILE_UPLOAD — `includes/class-alg-wc-checkout-files-upload.php:458` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-alg-wc-checkout-files-upload.php
+++ b/includes/class-alg-wc-checkout-files-upload.php
@@ -458 +458 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			move_uploaded_file( $file['tmp_name'], $tmp_dest_file );
```

---

```
======================================
Round Summary

Target:          checkout-files-upload-woocommerce
Version:         2.2.6
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      readfile( $tmp_file_name );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
