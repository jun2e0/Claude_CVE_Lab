# Vulnerability Scan Report — `fastdup` v2.7.3

- Generated: 2026-07-29 00:05:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `043fea786935ad4a0093e7c7c454e2391eeb04c7297c330149e8f30a4b4a37be`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 5 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/Endpoint/PackageApi.php:389` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Endpoint/PackageApi.php
+++ b/includes/Endpoint/PackageApi.php
@@ -389 +389 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 readfile( $file_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
```

### 🟢 XSS — `includes/Admin/Helper/LogHelper.php:13` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $id/$message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Helper/LogHelper.php
+++ b/includes/Admin/Helper/LogHelper.php
@@ -13 +13 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 $message = print_r( $message, true );
```

### 🟢 LFI — `includes/Admin/Helper/LogHelper.php:22` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $id/$message)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Helper/LogHelper.php
+++ b/includes/Admin/Helper/LogHelper.php
@@ -22 +22 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen( $filename, 'a' );
```

### 🟢 PATH_TRAVERSAL — `includes/Admin/Helper/LogHelper.php:24` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $id/$message)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Helper/LogHelper.php
+++ b/includes/Admin/Helper/LogHelper.php
@@ -24 +24 @@
+// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 fwrite( $handle, self::get_system_stats() );
```

### 🟢 DESERIALIZE — `includes/Admin/Package.php:440` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $package_id)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Package.php
+++ b/includes/Admin/Package.php
@@ -440 +440 @@
+// FIX: json_decode($obj) OR unserialize($obj, ['allowed_classes' => false])
 $obj = @unserialize( $row->package );
```

### 🟢 LFI — `includes/Endpoint/PackageApi.php:325` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/Endpoint/PackageApi.php
+++ b/includes/Endpoint/PackageApi.php
@@ -325 +325 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen( $file_path, 'rb' );
```

---

```
======================================
Round Summary

Target:          fastdup
Version:         2.7.3
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      readfile( $file_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_s
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
