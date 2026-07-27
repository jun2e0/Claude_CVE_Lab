# Vulnerability Scan Report — `code-profiler` v1.9.5

- Generated: 2026-07-27 06:54:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2c100943f0e508259f1cd209bb16df3061eddc768fe181fbd3a5655d850f7543`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 7 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `lib/helper.php:482` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/helper.php
+++ b/lib/helper.php
@@ -482 +482 @@
+			// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 			unlink( $file );
```

### 🟠 RCE — `lib/menu.php:37` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/menu.php
+++ b/lib/menu.php
@@ -37 +37 @@
+	// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $cprofiler_menu ) + allowlist
 	call_user_func( $cprofiler_menu );
```

### 🟠 LFI — `lib/menu_profiler.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/lib/menu_profiler.php
+++ b/lib/menu_profiler.php
@@ -84 +84 @@
+		// FIX: use an allowlist; validate_file($cp_data) and restrict to a known base dir
 		$cp_data	= json_decode( file_get_contents("$profile_path.summary.profile"), true );
```

### 🟡 XSS — `lib/menu_profiler.php:179` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/menu_profiler.php
+++ b/lib/menu_profiler.php
@@ -179 +179 @@
+// FIX: esc_html( $home )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo code_profiler_fetch_pages( $home, $cp_options ); ?>
```

### 🟡 XSS — `lib/menu_profiler.php:212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/menu_profiler.php
+++ b/lib/menu_profiler.php
@@ -212 +212 @@
+// FIX: esc_html( $site )   /* or esc_attr / wp_kses_post depending on context */
 <select name="backend" id="id-backend"><?php echo code_profiler_fetch_admin_pages( $site, $cp_options ) ?></select>
```

### 🟡 XSS — `lib/menu_profiler.php:226` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/menu_profiler.php
+++ b/lib/menu_profiler.php
@@ -226 +226 @@
+// FIX: esc_html( $cp_options['mem'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo code_profiler_fetch_crontasks( $cp_options['mem']['post'] ); ?>
```

### 🟡 XSS — `lib/menu_profiler.php:247` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/menu_profiler.php
+++ b/lib/menu_profiler.php
@@ -247 +247 @@
+// FIX: esc_html( $cp_options['mem'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value=""'. selected( $cp_options['mem']['theme'], $slug, false ) .'>'.
```

### 🟡 XSS — `lib/menu_profiler.php:266` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/menu_profiler.php
+++ b/lib/menu_profiler.php
@@ -266 +266 @@
+// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 echo '<option value="'. esc_attr( $name ) .'"'. selected( $cp_options['mem']['user_agent'], $name, false ) .'>'. esc_html( $name ) .'</option>';
```

### 🟡 XSS — `lib/menu_profiler.php:331` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/menu_profiler.php
+++ b/lib/menu_profiler.php
@@ -331 +331 @@
+// FIX: esc_html( $cp_options['mem'] )   /* or esc_attr / wp_kses_post depending on context */
 <p class="description" id="ct-1"<?php echo code_profiler_showhide( $cp_options['mem']['content_type'], 1 ) ?>>
```

### 🟡 XSS — `lib/menu_profiler.php:337` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/menu_profiler.php
+++ b/lib/menu_profiler.php
@@ -337 +337 @@
+// FIX: esc_html( $cp_options['mem'] )   /* or esc_attr / wp_kses_post depending on context */
 <p class="description" id="ct-2"<?php echo code_profiler_showhide( $cp_options['mem']['content_type'], 2 ) ?>>
```

### 🟢 PATH_TRAVERSAL — `lib/class-stream.php:133` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/class-stream.php
+++ b/lib/class-stream.php
@@ -133 +133 @@
+// FIX: sanitize_file_name( basename( $res ) ) + base-dir containment check
 $res = unlink( $path, $this->context );
```

### ⚪ LFI — `lib/helper.php:569` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/helper.php
+++ b/lib/helper.php
@@ -569 +569 @@
+	// FIX: use an allowlist; validate_file($fh) and restrict to a known base dir
 	$fh = fopen( "$file.$type.profile", 'rb');
```

### ⚪ PATH_TRAVERSAL — `lib/helper.php:750` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/helper.php
+++ b/lib/helper.php
@@ -750 +750 @@
+			// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 			unlink( $file );
```

## Cross-verified false positives

### ⚫ XSS — `lib/menu_profiles_list.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_profiles_list.php
+++ b/lib/menu_profiles_list.php
@@ -79 +79 @@
+			// FIX: esc_html( $_SERVER['QUERY_STRING'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo ' action="?'. esc_attr( $_SERVER['QUERY_STRING'] ) .'"';
```

### ⚫ XSS — `lib/menu_profiles_list.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/menu_profiles_list.php
+++ b/lib/menu_profiles_list.php
@@ -87 +87 @@
+			// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( esc_html__('Filter: %s'), '<code>' . esc_html( stripslashes( $_REQUEST['s'] ) ) . '</code>');
```

---

```
======================================
Round Summary

Target:          code-profiler
Version:         1.9.5
Finding:         path_traversal via unlink
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 2
Root Cause:      unlink( $file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
