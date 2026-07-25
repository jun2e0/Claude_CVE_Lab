# Vulnerability Scan Report — `rox-dynamic-cpt-fields-engine` v1.0.4

- Generated: 2026-07-25 02:21:27Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `5d6536fd5b0e3777ded30d31d61d87277fbe55d7a85312fce06d7b886f919a58`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### ⚪ XSS — `app/Fields/CPTMetaFieldsManager.php:1058` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Fields/CPTMetaFieldsManager.php
+++ b/app/Fields/CPTMetaFieldsManager.php
@@ -1058 +1058 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="rdcfe-image-field__preview-wrapper" <?php echo ! $value ? 'style="display:none;"' : ''; ?>>
```

### ⚪ XSS — `app/Fields/CPTMetaFieldsManager.php:1104` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Fields/CPTMetaFieldsManager.php
+++ b/app/Fields/CPTMetaFieldsManager.php
@@ -1104 +1104 @@
+						// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="#" class="rdcfe-btn rdcfe-btn--danger rdcfe-file-field__remove" <?php echo ! $value ? 'style="display:none;"' : ''; ?>>
```

### ⚪ XSS — `app/Fields/TaxonomyMetaFieldsManager.php:1092` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Fields/TaxonomyMetaFieldsManager.php
+++ b/app/Fields/TaxonomyMetaFieldsManager.php
@@ -1092 +1092 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="rdcfe-taxonomy-image-field__preview-wrapper" <?php echo ! $value ? 'style="display:none;"' : ''; ?>>
```

### ⚪ XSS — `app/Fields/TaxonomyMetaFieldsManager.php:1138` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Fields/TaxonomyMetaFieldsManager.php
+++ b/app/Fields/TaxonomyMetaFieldsManager.php
@@ -1138 +1138 @@
+						// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="#" class="rdcfe-taxonomy-btn rdcfe-taxonomy-btn--danger rdcfe-taxonomy-file-field__remove" <?php echo ! $value ? 'style="display:none;"' : ''; ?>>
```

## Cross-verified false positives

### ⚫ XSS — `app/Fields/CPTMetaFieldsManager.php:839` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/CPTMetaFieldsManager.php
+++ b/app/Fields/CPTMetaFieldsManager.php
@@ -839 +839 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				><?php echo esc_textarea( (string) $value ); ?></textarea>
```

### ⚫ XSS — `app/Fields/CPTMetaFieldsManager.php:853` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/CPTMetaFieldsManager.php
+++ b/app/Fields/CPTMetaFieldsManager.php
@@ -853 +853 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/CPTMetaFieldsManager.php:869` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/CPTMetaFieldsManager.php
+++ b/app/Fields/CPTMetaFieldsManager.php
@@ -869 +869 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/CPTMetaFieldsManager.php:883` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/CPTMetaFieldsManager.php
+++ b/app/Fields/CPTMetaFieldsManager.php
@@ -883 +883 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/CPTMetaFieldsManager.php:1072` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/CPTMetaFieldsManager.php
+++ b/app/Fields/CPTMetaFieldsManager.php
@@ -1072 +1072 @@
+						// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/CPTMetaFieldsManager.php:1097` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/CPTMetaFieldsManager.php
+++ b/app/Fields/CPTMetaFieldsManager.php
@@ -1097 +1097 @@
+						// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/CPTMetaFieldsManager.php:1212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/CPTMetaFieldsManager.php
+++ b/app/Fields/CPTMetaFieldsManager.php
@@ -1212 +1212 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/TaxonomyMetaFieldsManager.php:878` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/TaxonomyMetaFieldsManager.php
+++ b/app/Fields/TaxonomyMetaFieldsManager.php
@@ -878 +878 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				><?php echo esc_textarea( (string) $value ); ?></textarea>
```

### ⚫ XSS — `app/Fields/TaxonomyMetaFieldsManager.php:892` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/TaxonomyMetaFieldsManager.php
+++ b/app/Fields/TaxonomyMetaFieldsManager.php
@@ -892 +892 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/TaxonomyMetaFieldsManager.php:908` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/TaxonomyMetaFieldsManager.php
+++ b/app/Fields/TaxonomyMetaFieldsManager.php
@@ -908 +908 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/TaxonomyMetaFieldsManager.php:922` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/TaxonomyMetaFieldsManager.php
+++ b/app/Fields/TaxonomyMetaFieldsManager.php
@@ -922 +922 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/TaxonomyMetaFieldsManager.php:1106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/TaxonomyMetaFieldsManager.php
+++ b/app/Fields/TaxonomyMetaFieldsManager.php
@@ -1106 +1106 @@
+						// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/TaxonomyMetaFieldsManager.php:1131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/TaxonomyMetaFieldsManager.php
+++ b/app/Fields/TaxonomyMetaFieldsManager.php
@@ -1131 +1131 @@
+						// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 						value="<?php echo esc_attr( (string) $value ); ?>"
```

### ⚫ XSS — `app/Fields/TaxonomyMetaFieldsManager.php:1241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Fields/TaxonomyMetaFieldsManager.php
+++ b/app/Fields/TaxonomyMetaFieldsManager.php
@@ -1241 +1241 @@
+					// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( (string) $value ); ?>"
```

---

```
======================================
Round Summary

Target:          rox-dynamic-cpt-fields-engine
Version:         1.0.4
Finding:         xss via echo
Status:          needs_review
Candidates:      4  FalsePositives(x-verified): 14
Root Cause:      <div class="rdcfe-image-field__preview-wrapper" <?php echo ! $value ? 'style="di
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
