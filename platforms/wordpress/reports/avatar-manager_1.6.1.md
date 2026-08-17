# Vulnerability Scan Report — `avatar-manager` v1.6.1

- Generated: 2026-08-17 05:26:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `085f1d0a06b00bb512279b1770fc05700dad6b81b577bc26da14479921753b39`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `avatar-manager.php:798` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [second-order stored->read]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/avatar-manager.php
+++ b/avatar-manager.php
@@ -798 +798 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$file_attr = wp_handle_upload( $_FILES['avatar_manager_import'], $overrides );
```

### 🟠 FILE_UPLOAD — `avatar-manager.php:814` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_attachment with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [second-order stored->read]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/avatar-manager.php
+++ b/avatar-manager.php
@@ -814 +814 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$attachment_id = wp_insert_attachment( $attachment, $file_attr['file'] );
```

### 🟢 PATH_TRAVERSAL — `avatar-manager.php:654` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/avatar-manager.php
+++ b/avatar-manager.php
@@ -654 +654 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 @unlink( $file );
```

### 🟢 FILE_DELETE — `avatar-manager.php:654` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/avatar-manager.php
+++ b/avatar-manager.php
@@ -654 +654 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink( $file );
```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `avatar-manager.php:1452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/avatar-manager.php
+++ b/avatar-manager.php
@@ -1452 +1452 @@
+	// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	$file_attr = wp_upload_bits( $filename, null, $file['bits'] );
```

### ⚫ FILE_UPLOAD — `avatar-manager.php:1469` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/avatar-manager.php
+++ b/avatar-manager.php
@@ -1469 +1469 @@
+	// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	$attachment_id = wp_insert_attachment( $attachment, $file_attr['file'] );
```

---

```
======================================
Round Summary

Target:          avatar-manager
Version:         1.6.1
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      $file_attr = wp_handle_upload( $_FILES['avatar_manager_import'], $overrides );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
