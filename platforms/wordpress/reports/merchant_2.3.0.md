# Vulnerability Scan Report — `merchant` v2.3.0

- Generated: 2026-07-26 05:57:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2df5f0e69070af9369a12d617195ae7a2ebf2c2d164c25539f2829f9f23e827a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 24 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/classes/class-merchant-admin-menu.php:544` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/classes/class-merchant-admin-menu.php
+++ b/admin/classes/class-merchant-admin-menu.php
@@ -544 +544 @@
+// FIX: esc_html( $request_uri )   /* or esc_attr / wp_kses_post depending on context */
 #adminmenu .toplevel_page_merchant .wp-submenu li a[href="<?php echo $request_uri; //phpcs:ignore ?>"] {
```

### 🟡 LFI — `admin/pages/page-module.php:278` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/pages/page-module.php
+++ b/admin/pages/page-module.php
@@ -278 +278 @@
+// FIX: use an allowlist; validate_file($merchant_module_file) and restrict to a known base dir
 require $merchant_module_file;
```

### 🟢 RCE — `admin/classes/admin-options/class-merchant-abstract-field.php:98` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/classes/admin-options/class-merchant-abstract-field.php
+++ b/admin/classes/admin-options/class-merchant-abstract-field.php
@@ -98 +98 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 return call_user_func( $this->field['sanitize'], $value );
```

### 🟢 RCE — `admin/classes/admin-options/class-merchant-settings-saver.php:188` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/classes/admin-options/class-merchant-settings-saver.php
+++ b/admin/classes/admin-options/class-merchant-settings-saver.php
@@ -188 +188 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['sanitize'] ) + allowlist
 return call_user_func( $field['sanitize'], $value );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/modules/real-time-search/class-real-time-search.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ajax_search_callback`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_search_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['merchant-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/classes/class-merchant-modules.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-modules.php
+++ b/inc/classes/class-merchant-modules.php
@@ -106 +106 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://athemes.com/merchant/', array(
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:598` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -598 +598 @@
+						// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="text" name="' . esc_attr( $field_id ) . '" value="' . esc_attr( $value ) . '"';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:609` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -609 +609 @@
+						// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="text" name="' . esc_attr( $field_id ) . '" value="' . esc_attr( $value ) . '"';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:631` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -631 +631 @@
+						// FIX: esc_html( $step )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input step="' . esc_attr( $step ) . '" type="number" name="' . esc_attr( $field_id ) . '" value="' . esc_attr( $value ) . '" ' . wp_kses_post( $style ) . ' />';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:637` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -637 +637 @@
+						// FIX: esc_html( $step )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input step="' . esc_attr( $step ) . '" type="number" '.' name="' . esc_attr( $field_id ) . '" value="' . esc_attr( $value ) . '" ' . wp_kses_post( $style ) . ' />';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -642 +642 @@
+					// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<textarea name="' . esc_attr( $field_id ) . '">' . esc_textarea( $value ) . '</textarea>';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:652` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -652 +652 @@
+					// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="checkbox" name="' . esc_attr( $field_id ) . '" value="1"' . checked( $value, true, false ) . ' />';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:758` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -758 +758 @@
+						// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="radio" name="' . esc_attr( $field_id ) . '" value="' . esc_attr( $key ) . '"' . checked( $value, $key, false ) . ' />';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:784` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -784 +784 @@
+				// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="text" name="' . esc_attr( $field_id ) . '" value="' . esc_attr( $value ) . '" placeholder="' . esc_attr( $field['placeholder'] ) . '" />';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:794` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -794 +794 @@
+					// FIX: esc_html( $field['default'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<div class="merchant-color-picker" data-default-color="' . esc_attr( $field['default'] ) . '" style="background-color: ' . esc_attr( $value ? $value : $field['default'] ) . ';"></div>';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:795` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -795 +795 @@
+					// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="text" class="merchant-color-input" name="' . esc_attr( $field_id ) . '" value="' . esc_attr( $value ) . '" />';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:807` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -807 +807 @@
+						// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="radio" name="' . esc_attr( $field_id ) . '" value="' . esc_attr( $option_key ) . '"' . checked( $value, $option_key, false ) . ' /> ';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:860` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -860 +860 @@
+									// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 									echo '<input type="text" name="' . esc_attr( $field_id ) . '[' . esc_attr( $key ) . '][' . esc_attr( $sub_field_id ) . ']" value="' . esc_attr( $value[ $sub_field_id ] ) . '" />';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:863` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -863 +863 @@
+									// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 									echo '<input type="number" name="' . esc_attr( $field_id ) . '[' . esc_attr( $key ) . '][' . esc_attr( $sub_field_id ) . ']" value="' . esc_attr( $value[ $sub_field_id ] ) . '" />';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:870` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -870 +870 @@
+							// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<input type="text" name="' . esc_attr( $field_id ) . '[]" value="' . esc_attr( $value ) . '" />';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:902` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -902 +902 @@
+					// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="hidden" name="' . esc_attr( $field_id ) . '" value="' . esc_attr( $value ) . '" class="merchant-metabox-field-media-input" />';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:1085` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -1085 +1085 @@
+						// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . esc_attr( $key ) . '"' . selected( $key, $value, false ) . '>' . esc_html( $option ) . '</option>';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:1105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -1105 +1105 @@
+						// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . esc_attr( $key ) . '"' . selected( $key, $value, false ) . '>' . esc_html( $option ) . '</option>';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:1123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -1123 +1123 @@
+					// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<textarea name="' . esc_attr( $field_id ) . '">' . esc_textarea( $value ) . '</textarea>';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:1141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -1141 +1141 @@
+							// FIX: esc_html( $coupon_code )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<option value="' . esc_attr( $coupon_code ) . '"' . selected( esc_attr( $coupon_code ), $value, false ) . '>';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:1171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -1171 +1171 @@
+							// FIX: esc_html( $min )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="range" class="merchant-range-input" min="<?php echo esc_attr( $min ); ?>" max="<?php echo esc_attr( $max ); ?>" step="<?php echo esc_attr( $step ); ?>" value="<?php echo esc_attr( $value ); ?>" />
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:1172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -1172 +1172 @@
+							// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="number" class="merchant-range-number-input" name="<?php echo esc_attr( $field_id ); ?>" min="<?php echo esc_attr( $min ); ?>" max="<?php echo esc_attr( $max ); ?>" step="<?php echo esc_attr( $step ); ?>" value="<?php echo esc_attr( $value ); ?>" />
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:1235` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -1235 +1235 @@
+						// FIX: esc_html( $field['layouts'] )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<div class="merchant-metabox-field-flexible-content-item-title">' . esc_html( $field['layouts'][ $value['layout'] ]['title'] ) . '</div>';
```

### ⚫ XSS — `inc/classes/class-merchant-metabox.php:1263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/class-merchant-metabox.php
+++ b/inc/classes/class-merchant-metabox.php
@@ -1263 +1263 @@
+						// FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="hidden" name="' . esc_attr( $field_id ) . '[' . esc_attr( $value_key ) . '][layout]" value="' . esc_attr( $value['layout'] ) . '">';
```

---

```
======================================
Round Summary

Target:          merchant
Version:         2.3.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 24
Root Cause:      #adminmenu .toplevel_page_merchant .wp-submenu li a[href="<?php echo $request_ur
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
