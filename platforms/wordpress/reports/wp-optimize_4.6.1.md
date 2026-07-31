# Vulnerability Scan Report — `wp-optimize` v4.6.1

- Generated: 2026-07-31 11:48:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1ee905beca4bdfce99557a932d3440f2e59f36393d1f29eba54811a359c4292b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 7 |
| ⚫ likely_false_positive | 5 |

> Knowledge base has 9 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `cache/file-based-page-cache-functions.php:924` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/cache/file-based-page-cache-functions.php
+++ b/cache/file-based-page-cache-functions.php
@@ -924 +924 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile($path); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile -- If we use `get_contents` we need to echo it, it will result in not escaped error
```

### 🟢 HEADER_INJECTION — `cache/file-based-page-cache-functions.php:888` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/cache/file-based-page-cache-functions.php
+++ b/cache/file-based-page-cache-functions.php
@@ -888 +888 @@
+// FIX: strip CR/LF and sanitize before header( $modified_time )
 header('Last-Modified: ' . gmdate('D, d M Y H:i:s', $modified_time) . ' GMT');
```

### 🟢 HEADER_INJECTION — `cache/file-based-page-cache-functions.php:921` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/cache/file-based-page-cache-functions.php
+++ b/cache/file-based-page-cache-functions.php
@@ -921 +921 @@
+// FIX: strip CR/LF and sanitize before header( $modified_time )
 header('Last-Modified: ' . gmdate('D, d M Y H:i:s', $modified_time) . ' GMT');
```

### 🟢 XSS — `cache/file-based-page-cache-functions.php:924` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cache/file-based-page-cache-functions.php
+++ b/cache/file-based-page-cache-functions.php
@@ -924 +924 @@
+// FIX: esc_html( $path )   /* or esc_attr / wp_kses_post depending on context */
 readfile($path); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile -- If we use `get_contents` we need to echo it, it will result in not escaped error
```

### 🟢 LFI — `cache/file-based-page-cache-functions.php:971` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $headers_file)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/cache/file-based-page-cache-functions.php
+++ b/cache/file-based-page-cache-functions.php
@@ -971 +971 @@
+// FIX: use an allowlist; validate_file($headers_json) and restrict to a known base dir
 $headers_json = file_get_contents($headers_file);
```

### 🟢 PATH_TRAVERSAL — `cache/file-based-page-cache-functions.php:1645` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $src)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/cache/file-based-page-cache-functions.php
+++ b/cache/file-based-page-cache-functions.php
@@ -1645 +1645 @@
+// FIX: sanitize_file_name( basename( $src ) ) + base-dir containment check
 if (!@unlink($src) && file_exists($src)) {
```

### 🟢 FILE_DELETE — `cache/file-based-page-cache-functions.php:1645` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $src)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/cache/file-based-page-cache-functions.php
+++ b/cache/file-based-page-cache-functions.php
@@ -1645 +1645 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 if (!@unlink($src) && file_exists($src)) {
```

### 🟢 FILE_DELETE — `cache/file-based-page-cache-functions.php:1727` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rmdir`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $src)]: taint reaches rmdir

**Suggested fix (diff):**

```diff
--- a/cache/file-based-page-cache-functions.php
+++ b/cache/file-based-page-cache-functions.php
@@ -1727 +1727 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @rmdir($src);
```

## Cross-verified false positives

### ⚫ XSS — `cache/class-wpo-page-cache.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cache/class-wpo-page-cache.php
+++ b/cache/class-wpo-page-cache.php
@@ -388 +388 @@
+				// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 				printf('<script>window.onload = function() {alert("%s");}</script>', esc_js($message));
```

### ⚫ XSS — `cache/class-wpo-page-cache.php:464` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cache/class-wpo-page-cache.php
+++ b/cache/class-wpo-page-cache.php
@@ -464 +464 @@
+								// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 								'<?php echo esc_html($type); ?>',
```

### ⚫ XSS — `cache/class-wpo-page-cache.php:465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cache/class-wpo-page-cache.php
+++ b/cache/class-wpo-page-cache.php
@@ -465 +465 @@
+								// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 								'<?php echo wp_kses_post($message); ?>',
```

### ⚫ XSS — `cache/class-wpo-page-cache.php:475` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cache/class-wpo-page-cache.php
+++ b/cache/class-wpo-page-cache.php
@@ -475 +475 @@
+			// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="notice wpo-notice notice-<?php echo esc_attr($type); ?> is-dismissible">
```

### ⚫ XSS — `cache/class-wpo-page-cache.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/cache/class-wpo-page-cache.php
+++ b/cache/class-wpo-page-cache.php
@@ -476 +476 @@
+				// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 				<p><?php echo wp_kses_post($message); ?></p>
```

---

```
======================================
Round Summary

Target:          wp-optimize
Version:         4.6.1
Finding:         lfi via readfile
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 5
Root Cause:      readfile($path); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_o
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
