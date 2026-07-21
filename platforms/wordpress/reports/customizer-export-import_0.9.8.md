# Vulnerability Scan Report — `customizer-export-import` v0.9.8

- Generated: 2026-07-17 08:29:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a0f33ae633d8ea9936ba3030f56ca293eb9564b1675274991f5e16d9b545e6f`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🔵 PATH_TRAVERSAL — `classes/class-cei-core.php:274` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-cei-core.php
+++ b/classes/class-cei-core.php
@@ -274 +274 @@
+			// FIX: sanitize_file_name( basename( $_FILES['cei-import-file'] ) ) + base-dir containment check
 			unlink( $_FILES['cei-import-file']['tmp_name'] );
```

### 🔵 FILE_UPLOAD — `classes/class-cei-core.php:279` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-cei-core.php
+++ b/classes/class-cei-core.php
@@ -279 +279 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$file      = wp_handle_upload( $_FILES['cei-import-file'], $overrides );
```

### 🔵 LFI — `classes/class-cei-core.php:293` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-cei-core.php
+++ b/classes/class-cei-core.php
@@ -293 +293 @@
+		// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 		$raw  = file_get_contents( $file['file'] );
```

### 🔵 PATH_TRAVERSAL — `classes/class-cei-core.php:297` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/class-cei-core.php
+++ b/classes/class-cei-core.php
@@ -297 +297 @@
+		// FIX: sanitize_file_name( basename( $file['file'] ) ) + base-dir containment check
 		unlink( $file['file'] );
```

---

```
======================================
Round Summary

Target:          customizer-export-import
Version:         0.9.8
Finding:         path_traversal via unlink
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      unlink( $_FILES['cei-import-file']['tmp_name'] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
