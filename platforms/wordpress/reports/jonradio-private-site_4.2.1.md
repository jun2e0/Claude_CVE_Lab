# Vulnerability Scan Report — `jonradio-private-site` v4.2.1

- Generated: 2026-07-26 11:49:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `409bfe51f4ec4f51213c895e21ded6084def41199545334b916a19c7bd9c66c3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `admin/spam-account-cleanup.php:2289` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/admin/spam-account-cleanup.php
+++ b/admin/spam-account-cleanup.php
@@ -2289 +2289 @@
+	// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	if ( ! move_uploaded_file( $file['tmp_name'], $target ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.WP.AlternativeFunctions.file_system_operations_move_uploaded_file
```

### 🟡 LFI — `admin/spam-account-cleanup.php:2385` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/spam-account-cleanup.php
+++ b/admin/spam-account-cleanup.php
@@ -2385 +2385 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen( $path, 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

### 🟡 DESERIALIZE — `util/cmbhelpers.php:459` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/util/cmbhelpers.php
+++ b/util/cmbhelpers.php
@@ -459 +459 @@
+// FIX: json_decode($button_list_array) OR unserialize($button_list_array, ['allowed_classes' => false])
 $button_list_array = maybe_unserialize( $button_list_option );
```

### 🟡 DESERIALIZE — `util/cmbhelpers.php:502` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/util/cmbhelpers.php
+++ b/util/cmbhelpers.php
@@ -502 +502 @@
+// FIX: json_decode($button_list_array) OR unserialize($button_list_array, ['allowed_classes' => false])
 $button_list_array = maybe_unserialize( $button_list_option );
```

### 🟢 LFI — `util/utilities.php:1220` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/util/utilities.php
+++ b/util/utilities.php
@@ -1220 +1220 @@
+// FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
 $contents = file_get_contents( $tmp_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/public.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/public.php
+++ b/includes/public.php
@@ -328 +328 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect( $url ) goes to $url right after exit on the line that follows.
```

---

```
======================================
Round Summary

Target:          jonradio-private-site
Version:         4.2.1
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      if ( ! move_uploaded_file( $file['tmp_name'], $target ) ) { // phpcs:ignore Word
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
