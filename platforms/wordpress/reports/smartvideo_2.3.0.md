# Vulnerability Scan Report — `smartvideo` v2.3.0

- Generated: 2026-07-18 13:45:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f968c33b1d1fdc4d2f33f1287cfc19d77d83811567b0e9ebff3407f80f23d743`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/Smartvideo/UploadAccelerator.php:475` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Smartvideo/UploadAccelerator.php
+++ b/includes/Smartvideo/UploadAccelerator.php
@@ -475 +475 @@
+// FIX: use an allowlist; validate_file($out) and restrict to a known base dir
 $out = fopen( $accumPath, 'cb' );
```

### 🔵 LFI — `includes/Smartvideo/UploadAccelerator.php:486` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/Smartvideo/UploadAccelerator.php
+++ b/includes/Smartvideo/UploadAccelerator.php
@@ -486 +486 @@
+			// FIX: use an allowlist; validate_file($in) and restrict to a known base dir
 			$in = fopen( $tempName, 'rb' );
```

### 🔵 PATH_TRAVERSAL — `includes/Smartvideo/UploadAccelerator.php:554` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/Smartvideo/UploadAccelerator.php
+++ b/includes/Smartvideo/UploadAccelerator.php
@@ -554 +554 @@
+				// FIX: sanitize_file_name( basename( $accumPath ) ) + base-dir containment check
 				if ( ! rename( $accumPath, $tempName ) ) {
```

---

```
======================================
Round Summary

Target:          smartvideo
Version:         2.3.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $out = fopen( $accumPath, 'cb' );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
