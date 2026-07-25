# Vulnerability Scan Report — `wpc-product-options` v4.0.2

- Generated: 2026-07-25 12:10:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82154ed0302604e046e1d66549ad4e458555918759bb23a191afb8e581f38dc9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/class-cart.php:99` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-cart.php
+++ b/includes/class-cart.php
@@ -99 +99 @@
+// FIX: use an allowlist; validate_file($tmp_file_name) and restrict to a known base dir
 readfile( $tmp_file_name );
```

### 🟡 LFI — `includes/class-cart.php:153` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-cart.php
+++ b/includes/class-cart.php
@@ -153 +153 @@
+// FIX: use an allowlist; validate_file($tmp_file_name) and restrict to a known base dir
 readfile( $tmp_file_name );
```

### ⚪ FILE_UPLOAD — `includes/class-cart.php:318` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-cart.php
+++ b/includes/class-cart.php
@@ -318 +318 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$upload = wp_handle_upload( $file, [
```

## Cross-verified false positives

### ⚫ XSS — `templates/fields/checkbox.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/fields/checkbox.php
+++ b/templates/fields/checkbox.php
@@ -29 +29 @@
+                   // FIX: esc_html( $option['value'] )   /* or esc_attr / wp_kses_post depending on context */
                    value="<?php echo esc_attr( $option['value'] ); ?>" <?php echo esc_attr( ( $field['default_value'] && ( $field['value'] === $option['value'] ) ) || in_array( $option['value'], $default_value ) ? 'checked' : '' ); ?>>
```

### ⚫ XSS — `templates/fields/color-checkbox.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/fields/color-checkbox.php
+++ b/templates/fields/color-checkbox.php
@@ -27 +27 @@
+               // FIX: esc_html( $option['color'] )   /* or esc_attr / wp_kses_post depending on context */
                data-color="<?php echo esc_attr( $option['color'] ); ?>" <?php echo esc_attr( ( $field['default_value'] && ( $field['value'] === $option['value'] ) ) || in_array( $option['value'], $default_value ) ? 'checked' : '' ); ?>>
```

### ⚫ XSS — `templates/fields/color-radio.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/fields/color-radio.php
+++ b/templates/fields/color-radio.php
@@ -26 +26 @@
+               // FIX: esc_html( $option['color'] )   /* or esc_attr / wp_kses_post depending on context */
                data-color="<?php echo esc_attr( $option['color'] ); ?>" <?php echo esc_attr( ( $field['default_value'] && ( $field['value'] === $option['value'] ) ) || $default_value === $option['value'] ? 'checked' : '' ); ?>>
```

### ⚫ XSS — `templates/fields/image-checkbox.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/fields/image-checkbox.php
+++ b/templates/fields/image-checkbox.php
@@ -52 +52 @@
+               // FIX: esc_html( $option['image'] )   /* or esc_attr / wp_kses_post depending on context */
                data-image="<?php echo esc_attr( $option['image'] ); ?>" <?php echo esc_attr( ( $field['default_value'] && ( $field['value'] === $option['value'] ) ) || in_array( $option['value'], $default_value ) ? 'checked' : '' ); ?>>
```

### ⚫ XSS — `templates/fields/image-radio.php:51` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/fields/image-radio.php
+++ b/templates/fields/image-radio.php
@@ -51 +51 @@
+               // FIX: esc_html( $option['image'] )   /* or esc_attr / wp_kses_post depending on context */
                data-image="<?php echo esc_attr( $option['image'] ); ?>" <?php echo esc_attr( ( $field['default_value'] && ( $field['value'] === $option['value'] ) ) || $default_value === $option['value'] ? 'checked' : '' ); ?>>
```

### ⚫ XSS — `templates/fields/radio.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/fields/radio.php
+++ b/templates/fields/radio.php
@@ -27 +27 @@
+                   // FIX: esc_html( $option['value'] )   /* or esc_attr / wp_kses_post depending on context */
                    value="<?php echo esc_attr( $option['value'] ); ?>" <?php echo esc_attr( ( $field['default_value'] && ( $field['value'] === $option['value'] ) ) || $default_value === $option['value'] ? 'checked' : '' ); ?>>
```

### ⚫ XSS — `templates/fields/select.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/fields/select.php
+++ b/templates/fields/select.php
@@ -30 +30 @@
+                        // FIX: esc_html( $option['value'] )   /* or esc_attr / wp_kses_post depending on context */
                         value="<?php echo esc_attr( $option['value'] ); ?>" <?php echo esc_attr( ( $field['default_value'] && ( $field['value'] === $option['value'] ) ) || $default_value === $option['value'] ? 'selected' : '' ); ?>>
```

---

```
======================================
Round Summary

Target:          wpc-product-options
Version:         4.0.2
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 7
Root Cause:      readfile( $tmp_file_name );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
