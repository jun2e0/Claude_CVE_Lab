# Vulnerability Scan Report — `auto-listings` v2.7.4

- Generated: 2026-07-25 05:14:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3a0da15954b2493b4da64f830d94dfbd949cfef19f3ac0f045e05c46b705c239`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/functions.php:245` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:auto_listings_ajax_archive_item`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax auto_listings_ajax_archive_item() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/Enquiry/AdminColumns.php:243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Enquiry/AdminColumns.php
+++ b/src/Enquiry/AdminColumns.php
@@ -243 +243 @@
+							// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo esc_attr( $val ); ?>" <?php ( isset( $_GET[ $field ] ) ) ? selected( $_GET[ $field ], $val ) : ''; ?>><?php echo esc_html( $text ); ?></option>
```

### ⚫ XSS — `src/Listing/AdminColumns.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Listing/AdminColumns.php
+++ b/src/Listing/AdminColumns.php
@@ -244 +244 @@
+					// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo esc_attr( $val ); ?>" <?php selected( $selected, $val ); ?>><?php echo esc_html( $text ); ?></option>
```

### ⚫ XSS — `src/SearchForm.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/SearchForm.php
+++ b/src/SearchForm.php
@@ -366 +366 @@
+					// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo esc_attr( $val ); ?>" <?php selected( $val, $selected ); ?> ><?php echo esc_attr( $text ); ?></option>
```

### ⚫ XSS — `src/SearchForm.php:417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/SearchForm.php
+++ b/src/SearchForm.php
@@ -417 +417 @@
+						// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $val ); ?>" <?php selected( true, in_array( strval( $val ), $selected, true ) ); ?> ><?php echo esc_attr( $text ); ?></option>
```

### ⚫ XSS — `src/SearchForm/Shortcode/Control.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/SearchForm/Shortcode/Control.php
+++ b/src/SearchForm/Shortcode/Control.php
@@ -24 +24 @@
+		// FIX: esc_html( $args['name'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="als-field als-field--<?php echo esc_attr( str_replace( '_', '-', $args['name'] ) ); ?> <?php echo esc_attr( $class_selected ); ?>">
```

### ⚫ XSS — `src/SearchForm/Shortcode/Control.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/SearchForm/Shortcode/Control.php
+++ b/src/SearchForm/Shortcode/Control.php
@@ -65 +65 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr( $value ); ?>" <?php selected( in_array( $value, $selected ) ); ?>><?php echo esc_html( $label ); ?></option>
```

---

```
======================================
Round Summary

Target:          auto-listings
Version:         2.7.4
Finding:         broken_access_control via authed-ajax:auto_listings_ajax_archive_item
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 6
Root Cause:      wp_ajax_auto_listings_ajax_archive_item -> auto_listings_ajax_archive_item()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
