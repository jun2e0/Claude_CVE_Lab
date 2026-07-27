# Vulnerability Scan Report — `amcharts-charts-and-maps` v1.4.6

- Generated: 2026-07-27 02:43:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e421e3efc0e06d3e4594e4247a17037aa46e7d96475063b93222e27d422aed48`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 7 |
| ⚫ likely_false_positive | 9 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/editing.php:470` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/editing.php
+++ b/includes/editing.php
@@ -470 +470 @@
+		// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="post" id="<?php echo '' != $slug ? esc_attr( $slug ) : $id; ?>"><?php echo $post->post_title; ?></li>
```

### 🟠 XSS — `includes/preview.php:34` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/preview.php
+++ b/includes/preview.php
@@ -34 +34 @@
+		// FIX: esc_html( $_POST['amcharts_html'] )   /* or esc_attr / wp_kses_post depending on context */
 		<?php	echo amcharts_parse_code( amcharts_stripslashes( $_POST['amcharts_html'] ) ); ?>
```

### 🟡 XSS — `includes/settings.php:196` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -196 +196 @@
+// FIX: esc_html( $settings['version'] )   /* or esc_attr / wp_kses_post depending on context */
 <strong>amCharts <?php echo $settings['version']; ?></strong>
```

### 🟡 XSS — `includes/settings.php:218` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -218 +218 @@
+// FIX: esc_html( $settings['version'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="amcharts-switch-version" name="target_version" value="<?php echo in_array( $settings['version'], array('3', '4', '5') ) ? $settings['version'] : '5'; ?>" />
```

### 🟡 XSS — `includes/settings.php:396` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -396 +396 @@
+// FIX: esc_html( $settings['resources'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo nl2br( $settings['resources'] ); ?>
```

### 🟡 XSS — `includes/settings.php:437` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -437 +437 @@
+// FIX: esc_html( $chart_type )   /* or esc_attr / wp_kses_post depending on context */
 ?><li><a href="#tabs-<?php echo $chart_type; ?>"><?php echo $chart_type_name; ?></a></li><?php
```

### 🟡 XSS — `includes/settings.php:448` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -448 +448 @@
+// FIX: esc_html( $chart_type )   /* or esc_attr / wp_kses_post depending on context */
 ?><div id="tabs-<?php echo $chart_type; ?>" class="amcharts-tab">
```

### 🟡 XSS — `includes/settings.php:457` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -457 +457 @@
+// FIX: esc_html( $settings['chart_types'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo nl2br( $settings['chart_types'][$chart_type]['default_resources'] ); ?>
```

### 🟡 XSS — `includes/settings.php:483` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -483 +483 @@
+// FIX: esc_html( $chart_type )   /* or esc_attr / wp_kses_post depending on context */
 <label><input type="checkbox" name="chart_types[<?php echo $chart_type; ?>][custom_resources]" class="amcharts-edit-myself" value="1" <?php
```

## Cross-verified false positives

### ⚫ XSS — `includes/settings.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -463 +463 @@
+// FIX: esc_html( $chart_type )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="chart_types[<?php echo $chart_type; ?>][default_resources]" rows="4" class="widefat amcharts-resources"><?php echo esc_textarea( $settings['chart_types'][$chart_type]['default_resources'] ); ?></textarea>
```

### ⚫ XSS — `includes/settings.php:474` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -474 +474 @@
+// FIX: esc_html( $lib )   /* or esc_attr / wp_kses_post depending on context */
 ?><option value="<?php echo esc_attr( $lib ); ?>"><?php echo $lib; ?></option><?php
```

### ⚫ XSS — `includes/settings.php:497` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -497 +497 @@
+// FIX: esc_html( $chart_type )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="chart_types[<?php echo $chart_type; ?>][default_html]" class="widefat code code-html"><?php echo esc_textarea( $settings['chart_types'][$chart_type]['default_html'] ); ?></textarea>
```

### ⚫ XSS — `includes/settings.php:506` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings.php
+++ b/includes/settings.php
@@ -506 +506 @@
+// FIX: esc_html( $chart_type )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="chart_types[<?php echo $chart_type; ?>][default_javascript]" class="widefat code code-javascript"><?php echo esc_textarea( $settings['chart_types'][$chart_type]['default_javascript'] ); ?></textarea>
```

### ⚫ XSS — `includes/editing.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/editing.php
+++ b/includes/editing.php
@@ -72 +72 @@
+			// FIX: esc_html( $post_resources )   /* or esc_attr / wp_kses_post depending on context */
 			<textarea name="resources" id="amcharts-resources" class="widefat amcharts-resources"><?php echo esc_textarea( $post_resources ); ?></textarea>
```

### ⚫ XSS — `includes/editing.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/editing.php
+++ b/includes/editing.php
@@ -109 +109 @@
+		// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 		<textarea name="html" class="widefat code code-html" id="amcharts-html"><?php echo esc_textarea( $html ); ?></textarea>
```

### ⚫ XSS — `includes/editing.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/editing.php
+++ b/includes/editing.php
@@ -140 +140 @@
+		// FIX: esc_html( $javascript )   /* or esc_attr / wp_kses_post depending on context */
 		<textarea name="javascript" class="widefat code code-javascript" id="amcharts-javascript"><?php echo esc_textarea( $javascript ); ?></textarea>
```

### ⚫ XSS — `includes/editing.php:204` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/editing.php
+++ b/includes/editing.php
@@ -204 +204 @@
+		// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 		<input name="slug" type="text" class="widefat" id="amcharts-slug" value="<?php echo esc_attr( $slug ); ?>" />
```

### ⚫ XSS — `includes/editing.php:409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/editing.php
+++ b/includes/editing.php
@@ -409 +409 @@
+					// FIX: esc_html( $_GET['l'] )   /* or esc_attr / wp_kses_post depending on context */
 					data.language = '<?php echo esc_js( $_GET['l'] ); ?>';
```

---

```
======================================
Round Summary

Target:          amcharts-charts-and-maps
Version:         1.4.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 9
Root Cause:      <li class="post" id="<?php echo '' != $slug ? esc_attr( $slug ) : $id; ?>"><?php
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
