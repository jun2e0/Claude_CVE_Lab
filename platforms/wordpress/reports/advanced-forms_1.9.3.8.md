# Vulnerability Scan Report — `advanced-forms` v1.9.3.8

- Generated: 2026-07-25 01:45:32Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `566eadc47afb1f74a9fc7a0020b6d5ff9eb6eb6716eb329cdc365d93312265a7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/forms/forms-export.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/forms/forms-export.php
+++ b/admin/forms/forms-export.php
@@ -55 +55 @@
+			// FIX: esc_html( $form['title'] )   /* or esc_attr / wp_kses_post depending on context */
 			<h1 class="wp-heading-inline"><?php _e( 'Exporting', 'advanced-forms' ); ?> "<?php echo $form['title']; ?>
```

### 🟠 XSS — `admin/forms/forms-preview.php:47` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/forms/forms-preview.php
+++ b/admin/forms/forms-preview.php
@@ -47 +47 @@
+		// FIX: esc_html( $form['title'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo sprintf( '<h1 class="wp-heading-inline">%s "%s"</h1>', __( 'Previewing', 'advanced-forms' ), $form['title'] );
```

### 🟠 XSS — `admin/forms/forms-preview.php:48` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/forms/forms-preview.php
+++ b/admin/forms/forms-preview.php
@@ -48 +48 @@
+		// FIX: esc_html( $form['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo sprintf( '<a href="%s" class="page-title-action">%s</a>', get_edit_post_link( $form['post_id'] ), __( 'Back to form', 'advanced-forms' ) );
```

### 🟢 XSS — `admin/admin-entries.php:175` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/admin-entries.php
+++ b/admin/admin-entries.php
@@ -175 +175 @@
+// FIX: esc_html( $form['key'] )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf( '<option value="%s" %s>%s</option>', $form['key'], $selected, $form['title'] );
```

### 🟢 XSS — `admin/admin-forms.php:202` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/admin-forms.php
+++ b/admin/admin-forms.php
@@ -202 +202 @@
+// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 echo get_post_meta( $post_id, 'form_key', true );
```

### 🟢 XSS — `admin/forms/forms-export.php:68` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/forms/forms-export.php
+++ b/admin/forms/forms-export.php
@@ -68 +68 @@
+// FIX: esc_html( $form_json_link )   /* or esc_attr / wp_kses_post depending on context */
 <a class="button button-primary" href="<?php echo $form_json_link; ?>">
```

### 🟢 XSS — `admin/forms/forms-export.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/forms/forms-export.php
+++ b/admin/forms/forms-export.php
@@ -81 +81 @@
+// FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
 <pre class="export-code"><?php echo $code; ?></pre>
```

### 🟢 HEADER_INJECTION — `admin/forms/forms-export.php:176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/admin/forms/forms-export.php
+++ b/admin/forms/forms-export.php
@@ -176 +176 @@
+// FIX: strip CR/LF and sanitize before header( $file_name )
 header( 'Content-disposition: attachment; filename=' . $file_name );
```

### 🟢 XSS — `core/forms/forms-rendering.php:431` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/forms/forms-rendering.php
+++ b/core/forms/forms-rendering.php
@@ -431 +431 @@
+// FIX: esc_html( $attributes )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf( '<div %s>', acf_esc_atts( $attributes ) );
```

### 🟢 XSS — `core/forms/forms-rendering.php:439` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/forms/forms-rendering.php
+++ b/core/forms/forms-rendering.php
@@ -439 +439 @@
+// FIX: esc_html( $field['key'] )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf( '<label for="acf-%s">%s</label>', $field['key'], $label );
```

### 🟢 XSS — `core/forms/forms-rendering.php:455` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/forms/forms-rendering.php
+++ b/core/forms/forms-rendering.php
@@ -455 +455 @@
+// FIX: esc_html( $instructions )   /* or esc_attr / wp_kses_post depending on context */
 echo $instructions;
```

### 🔵 LFI — `admin/forms/forms-import.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/forms/forms-import.php
+++ b/admin/forms/forms-import.php
@@ -96 +96 @@
+    // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
     $json = file_get_contents( $file['tmp_name'] );
```

### ⚪ HEADER_INJECTION — `core/forms/forms-submissions.php:379` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/forms/forms-submissions.php
+++ b/core/forms/forms-submissions.php
@@ -379 +379 @@
+		// FIX: strip CR/LF and sanitize before header( $key )
 		setcookie( self::get_cookie_name(), $key, $expiration_time, '/' );
```

---

```
======================================
Round Summary

Target:          advanced-forms
Version:         1.9.3.8
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 0
Root Cause:      <h1 class="wp-heading-inline"><?php _e( 'Exporting', 'advanced-forms' ); ?> "<?p
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
