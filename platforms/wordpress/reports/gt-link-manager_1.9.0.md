# Vulnerability Scan Report — `gt-link-manager` v1.9.0

- Generated: 2026-09-20 00:46:44Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4d25955541f748db5d447cc965ec53e0076d3bdb9124a94f202e12de4d7cc8fa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/class-gt-link-import.php:290` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/class-gt-link-import.php
+++ b/includes/class-gt-link-import.php
@@ -290 +290 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle    = fopen( $file_path, 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

### 🟢 HEADER_INJECTION — `includes/class-gt-link-rest-api.php:376` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-gt-link-rest-api.php
+++ b/includes/class-gt-link-rest-api.php
@@ -376 +376 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'X-WP-Total', (string) $total );
```

### 🟢 OPTIONS_WRITE — `includes/class-gtlm-analytics.php:389` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $config)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-gtlm-analytics.php
+++ b/includes/class-gtlm-analytics.php
@@ -389 +389 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::OPTION, $config, false );
```

### 🟢 FILE_UPLOAD — `includes/class-gtlm-import-file.php:55` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/class-gtlm-import-file.php
+++ b/includes/class-gtlm-import-file.php
@@ -55 +55 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( ! move_uploaded_file( $tmp, $path ) || ! chmod( $path, 0600 ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod
```

### 🟢 FILE_DELETE — `includes/class-gtlm-import-file.php:84` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $token)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/includes/class-gtlm-import-file.php
+++ b/includes/class-gtlm-import-file.php
@@ -84 +84 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $file );
```

---

```
======================================
Round Summary

Target:          gt-link-manager
Version:         1.9.0
Finding:         lfi via fopen
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $handle    = fopen( $file_path, 'r' ); // phpcs:ignore WordPress.WP.AlternativeF
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
