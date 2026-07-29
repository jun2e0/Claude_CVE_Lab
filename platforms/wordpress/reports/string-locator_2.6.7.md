# Vulnerability Scan Report — `string-locator` v2.6.7

- Generated: 2026-07-29 11:59:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `24735405175e3b4714d4e872ddf8a699376534c75cd2a75e1f1e6e1c6878ca40`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-save.php:65` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-save.php
+++ b/includes/class-save.php
@@ -65 +65 @@
+			// FIX: use an allowlist; validate_file($original) and restrict to a known base dir
 			$original = file_get_contents( $path );
```

### 🟠 LFI — `views/editors/default.php:73` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/editors/default.php
+++ b/views/editors/default.php
@@ -73 +73 @@
+	// FIX: use an allowlist; validate_file($readfile) and restrict to a known base dir
 	$readfile = fopen( $file, 'r' );
```

### 🟡 XSS — `views/search.php:94` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/search.php
+++ b/views/search.php
@@ -94 +94 @@
+// FIX: esc_html( $searchers )   /* or esc_attr / wp_kses_post depending on context */
 echo $searchers;
```

### 🔵 LFI — `includes/class-save.php:147` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-save.php
+++ b/includes/class-save.php
@@ -147 +147 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		$file        = fopen( $path, 'w' );
```

### 🔵 XSS — `views/editors/default.php:213` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/views/editors/default.php
+++ b/views/editors/default.php
@@ -213 +213 @@
+						// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo gmdate( 'Y-m-d H:i:s', filemtime( $file ) ); ?>
```

## Cross-verified false positives

### ⚫ XSS — `views/editors/default.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/editors/default.php
+++ b/views/editors/default.php
@@ -196 +196 @@
+						// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo esc_html( str_replace( ABSPATH, '', $file ) ); ?>
```

### ⚫ XSS — `views/editors/default.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/editors/default.php
+++ b/views/editors/default.php
@@ -197 +197 @@
+						// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 						<span title="<?php echo esc_attr( sprintf( /* translators: File path. */ esc_html__( 'Full file path: %s', 'string-locator' ), $file ) ); ?>" class="dashicons dashicons-editor-help"></span>
```

### ⚫ XSS — `views/editors/default.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/editors/default.php
+++ b/views/editors/default.php
@@ -205 +205 @@
+						// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo esc_html( size_format( filesize( $file ), 1 ) ); ?>
```

### ⚫ XSS — `views/search.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/search.php
+++ b/views/search.php
@@ -99 +99 @@
+		// FIX: esc_html( $search_string )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" name="string-locator-string" id="string-locator-string" value="<?php echo esc_attr( $search_string ); ?>" />
```

---

```
======================================
Round Summary

Target:          string-locator
Version:         2.6.7
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 4
Root Cause:      $original = file_get_contents( $path );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
