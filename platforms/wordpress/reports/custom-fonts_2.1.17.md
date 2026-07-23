# Vulnerability Scan Report — `custom-fonts` v2.1.17

- Generated: 2026-07-23 02:22:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `31b9d7e7b96ddb251e3f45ca9b0f8ea2a07caa13fe087957cc7c08205c72a120`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 8 |

## Cross-verified false positives

### ⚫ XSS — `includes/class-bsf-custom-fonts-admin.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-bsf-custom-fonts-admin.php
+++ b/includes/class-bsf-custom-fonts-admin.php
@@ -330 +330 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" id="font-<?php echo esc_attr( $id ); ?>" class="bsf-custom-fonts-link <?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( Bsf_Custom_Fonts_Taxonomy::$register_taxonomy_slug ); ?>[<?php echo esc_attr( $id ); ?>]" value="<?php echo esc_attr( $value ); ?>" />
```

### ⚫ XSS — `includes/class-bsf-custom-fonts-admin.php:350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-bsf-custom-fonts-admin.php
+++ b/includes/class-bsf-custom-fonts-admin.php
@@ -350 +350 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" id="font-<?php echo esc_attr( $id ); ?>" class="bsf-custom-fonts-link <?php echo esc_attr( $id ); ?>" data-name="<?php echo '[' . esc_attr( $id ) . ']'; ?>" name="bsf_custom_fonts<?php echo '[' . esc_attr( $id ) . ']'; ?>" value="<?php echo esc_attr( $value ); ?>" />
```

### ⚫ XSS — `includes/class-bsf-custom-fonts-admin.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-bsf-custom-fonts-admin.php
+++ b/includes/class-bsf-custom-fonts-admin.php
@@ -374 +374 @@
+						// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $key ); ?>"><?php echo esc_html( $value ); ?></option>;
```

### ⚫ XSS — `includes/class-bsf-custom-fonts-admin.php:401` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-bsf-custom-fonts-admin.php
+++ b/includes/class-bsf-custom-fonts-admin.php
@@ -401 +401 @@
+						// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $key ); ?>" <?php echo ( $key == $selected ) ? ' selected="selected"' : ''; ?> ><?php echo esc_html( $value ); ?></option>;
```

### ⚫ XSS — `includes/class-bsf-custom-fonts-admin.php:427` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-bsf-custom-fonts-admin.php
+++ b/includes/class-bsf-custom-fonts-admin.php
@@ -427 +427 @@
+						// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $key ); ?>" <?php echo $selected_value == $key ? 'selected="selected"' : ''; ?>><?php echo esc_html( $value ); ?></option>
```

### ⚫ XSS — `includes/class-bsf-custom-fonts-admin.php:457` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-bsf-custom-fonts-admin.php
+++ b/includes/class-bsf-custom-fonts-admin.php
@@ -457 +457 @@
+							// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo esc_attr( $key ); ?>" <?php selected( $key, $saved_val ); ?>><?php echo esc_html( $value ); ?></option>;
```

### ⚫ XSS — `includes/class-bsf-custom-fonts-admin.php:484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-bsf-custom-fonts-admin.php
+++ b/includes/class-bsf-custom-fonts-admin.php
@@ -484 +484 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<input id="metadata-<?php echo esc_attr( $id ); ?>" type="text" class="bsf-custom-fonts-link <?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( Bsf_Custom_Fonts_Taxonomy::$register_taxonomy_slug ); ?>[<?php echo esc_attr( $id ); ?>]" value="<?php echo esc_attr( $value ); ?>" />
```

### ⚫ XSS — `includes/class-bsf-custom-fonts-admin.php:510` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-bsf-custom-fonts-admin.php
+++ b/includes/class-bsf-custom-fonts-admin.php
@@ -510 +510 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<input id="metadata-<?php echo esc_attr( $id ); ?>" type="text" class="bsf-custom-fonts-link <?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( Bsf_Custom_Fonts_Taxonomy::$register_taxonomy_slug ); ?>[<?php echo esc_attr( $key ); ?>]" value="<?php echo esc_attr( $value ); ?>" />
```

---

```
======================================
Round Summary

Target:          custom-fonts
Version:         2.1.17
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 8
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
