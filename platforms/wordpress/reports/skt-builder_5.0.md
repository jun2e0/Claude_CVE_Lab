# Vulnerability Scan Report — `skt-builder` v5.0

- Generated: 2026-08-12 09:05:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2c6498a440484c9428f123eeb6d22ece9bdc266ef269b10492ea303ca61cb34d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `sktbuilder.php:892` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -892 +892 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( update_option( 'sktbuilder_libraries', $list_libs ) ) {
```

### 🟢 OPTIONS_WRITE — `sktbuilder.php:991` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -991 +991 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 if ( update_option( 'sktbuilder_libraries', $list_libs ) ) {
```

### 🟢 FILE_DELETE — `sktbuilder.php:1048` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -1048 +1048 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($movefile['file']); // Clean up uploaded ZIP file
```

### 🔵 LFI — `sktbuilder.php:973` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -973 +973 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		if ( ! $data = @file_get_contents( $lib_url ) ) {
```

### 🔵 FILE_UPLOAD — `sktbuilder.php:1038` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -1038 +1038 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $movefile = wp_handle_upload($uploadedfile, $overrides);
```

### ⚪ LFI — `sktbuilder.php:320` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -320 +320 @@
+				// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 				if ( $data = @file_get_contents( $lib_url ) ) {
```

### ⚪ FILE_UPLOAD — `sktbuilder.php:742` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -742 +742 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$file_return = wp_handle_upload( $file, array( 'test_form' => false ) );
```

### 🔶 BROKEN_ACCESS_CONTROL — `sktbuilder.php:773` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler addNewImage is [NO-GUARD | HIGH] with guard=wp_ajax_sktbuilder_add_new_image and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `sktbuilder.php:809` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler addNewVideo is [NO-GUARD | HIGH] with guard=wp_ajax_sktbuilder_add_new_video and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `sktbuilder.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -396 +396 @@
+    // FIX: use an allowlist; validate_file($incoming) and restrict to a known base dir
     $incoming = file_get_contents( 'php://input' );
```

### ⚫ LFI — `sktbuilder.php:499` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -499 +499 @@
+	    // FIX: use an allowlist; validate_file($incoming) and restrict to a known base dir
 	    $incoming = file_get_contents( 'php://input' );
```

### ⚫ FILE_DELETE — `sktbuilder.php:1063` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -1063 +1063 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($movefile['file']); // Clean up uploaded ZIP file
```

### ⚫ FILE_DELETE — `sktbuilder.php:1073` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -1073 +1073 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($movefile['file']); // Clean up uploaded ZIP file
```

### ⚫ OPTIONS_WRITE — `sktbuilder.php:1085` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -1085 +1085 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('sktbuilder_libraries', $list_libs);
```

### ⚫ FILE_DELETE — `sktbuilder.php:1092` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -1092 +1092 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file($movefile['file']);
```

### ⚫ XSS — `sktbuilder.php:802` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -802 +802 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode( $data );
```

### ⚫ XSS — `sktbuilder.php:837` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sktbuilder.php
+++ b/sktbuilder.php
@@ -837 +837 @@
+		// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode( $data );
```

---

```
======================================
Round Summary

Target:          skt-builder
Version:         5.0
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 8
Root Cause:      if ( update_option( 'sktbuilder_libraries', $list_libs ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
