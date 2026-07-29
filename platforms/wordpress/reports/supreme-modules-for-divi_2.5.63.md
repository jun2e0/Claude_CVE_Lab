# Vulnerability Scan Report — `supreme-modules-for-divi` v2.5.63

- Generated: 2026-07-29 09:44:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1cb1842bdaa2611a324f1d45c03d0858b06b9bf254715bddf30a109c1605157f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/modules/CalderaForms/includes/dropdown/field.php:21` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/modules/CalderaForms/includes/dropdown/field.php
+++ b/includes/modules/CalderaForms/includes/dropdown/field.php
@@ -21 +21 @@
+// FIX: esc_html( $attr_string )   /* or esc_attr / wp_kses_post depending on context */
 <select <?php echo $attr_string . ' ' . $field_required . ' ' . $field_structure['aria']; ?> >
```

### 🟢 XSS — `includes/class-dsm-supreme-modules-for-divi.php:532` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-dsm-supreme-modules-for-divi.php
+++ b/includes/class-dsm-supreme-modules-for-divi.php
@@ -532 +532 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 <div class="dsm-header-footer-meta-box dsm_<?php echo get_post_meta( $post->ID, 'dsm-header-footer-meta-box-options', true ); ?>">
```

### 🟢 XSS — `includes/class-dsm-supreme-modules-for-divi.php:559` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-dsm-supreme-modules-for-divi.php
+++ b/includes/class-dsm-supreme-modules-for-divi.php
@@ -559 +559 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 <input name="dsm-css-classes-meta-box-options" style="width:100%;" type="text" value="<?php echo get_post_meta( $post->ID, 'dsm-css-classes-meta-box-options', true ); ?>">
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-dsm-supreme-modules-for-divi.php:989` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-dsm-supreme-modules-for-divi.php
+++ b/includes/class-dsm-supreme-modules-for-divi.php
@@ -989 +989 @@
+			// FIX: esc_html( $_POST['cf7_library'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo do_shortcode( '[contact-form-7 id="' . sanitize_text_field( wp_unslash( $_POST['cf7_library'] ) ) . '"]' );
```

### ⚫ XSS — `includes/class-dsm-supreme-modules-for-divi.php:1292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-dsm-supreme-modules-for-divi.php
+++ b/includes/class-dsm-supreme-modules-for-divi.php
@@ -1292 +1292 @@
+				// FIX: esc_html( $_POST['cf_library'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo do_shortcode( '[caldera_form id="' . sanitize_text_field( wp_unslash( $_POST['cf_library'] ) ) . '"]' );
```

### ⚫ XSS — `includes/modules/CalderaForms/includes/dropdown/field.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/modules/CalderaForms/includes/dropdown/field.php
+++ b/includes/modules/CalderaForms/includes/dropdown/field.php
@@ -52 +52 @@
+					// FIX: esc_html( $option[ 'value' ] )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo esc_attr( $option[ 'value' ] ); ?>" <?php if ( $field_value == $option[ 'value' ] ){ ?>selected="selected"<?php } ?> data-calc-value="<?php echo esc_attr( Caldera_Forms_Field_Util::get_option_calculation_value( $option, $field, $form ) ); ?>" <?php if ( isset( $disabled[$option_key] ) &&  $disabled[$option_key] === true ) { ?>disabled<?php } ?>>
```

---

```
======================================
Round Summary

Target:          supreme-modules-for-divi
Version:         2.5.63
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      <select <?php echo $attr_string . ' ' . $field_required . ' ' . $field_structure
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
