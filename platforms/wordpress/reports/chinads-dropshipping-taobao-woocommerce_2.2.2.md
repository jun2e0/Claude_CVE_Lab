# Vulnerability Scan Report — `chinads-dropshipping-taobao-woocommerce` v2.2.2

- Generated: 2026-08-25 01:32:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `21c679bbe3bd3eea0a7979946ae292bd1ec2ad40eb3c65ed0a779a434d9a6600`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/settings-helper.php:319` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/settings-helper.php
+++ b/admin/settings-helper.php
@@ -319 +319 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				printf( "<option value='%s' %s>%s</option>", esc_attr( $value ), selected( $saved, $value ), esc_html( $text ) );
```

### 🟠 XSS — `admin/views/html-price-rule-setting.php:105` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches printf with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/admin/views/html-price-rule-setting.php
+++ b/admin/views/html-price-rule-setting.php
@@ -105 +105 @@
+									// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 									printf( "<option value='%s' %s>%s</option>", esc_attr( $value ), selected( $plus_value_type[ $i ], $value, false ), esc_html( $text ) );
```

### 🟡 XSS — `admin/views/html-price-rule-setting.php:166` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/views/html-price-rule-setting.php
+++ b/admin/views/html-price-rule-setting.php
@@ -166 +166 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 printf( "<option value='%s' %s>%s</option>", esc_attr( $value ), selected( $plus_value_type_d, $value, false ), esc_html( $text ) );
```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/recommend.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler admin_head is [ANY-LOGGED-IN? | CRITICAL] with guard=wad_dismiss_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/import-list.php:2111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/import-list.php
+++ b/admin/import-list.php
@@ -2111 +2111 @@
+				// FIX: esc_html( $variation['skuId'] )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<option value="%s" %s>%s</option>', esc_attr( $variation['skuId'] ), esc_attr( $selected ), esc_html( $attribute ) );
```

### ⚫ XSS — `admin/views/html-price-rule-setting.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/html-price-rule-setting.php
+++ b/admin/views/html-price-rule-setting.php
@@ -89 +89 @@
+                                        // FIX: esc_html( $price_from[ $i ] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input step="any" type="number" min="0" name="tbds_price_from[]" class="tbds-price-from" value="<?php echo esc_attr( $price_from[ $i ] ); ?>">
```

### ⚫ XSS — `admin/views/html-price-rule-setting.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/html-price-rule-setting.php
+++ b/admin/views/html-price-rule-setting.php
@@ -96 +96 @@
+                                        // FIX: esc_html( $price_to[ $i ] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input step="any" type="number" min="0" value="<?php echo esc_attr( $price_to[ $i ] ); ?>" name="tbds_price_to[]" class="tbds-price-to">
```

### ⚫ XSS — `admin/views/html-price-rule-setting.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/html-price-rule-setting.php
+++ b/admin/views/html-price-rule-setting.php
@@ -113 +113 @@
+                                // FIX: esc_html( $plus_sale_value[ $i ] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="number" min="-1" step="any" value="<?php echo esc_attr( $plus_sale_value[ $i ] ); ?>" name="tbds_plus_sale_value[]" class="tbds-plus-sale-value">
```

### ⚫ XSS — `admin/views/html-price-rule-setting.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/html-price-rule-setting.php
+++ b/admin/views/html-price-rule-setting.php
@@ -120 +120 @@
+                                // FIX: esc_html( $plus_value[ $i ] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="number" min="0" step="any" value="<?php echo esc_attr( $plus_value[ $i ] ); ?>" name="tbds_plus_value[]" class="tbds-plus-value">
```

### ⚫ XSS — `inc/setup-wizard.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/setup-wizard.php
+++ b/inc/setup-wizard.php
@@ -211 +211 @@
+                                   // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                                    value="<?php echo esc_attr( $this->settings->get_param( 'import_currency_rate' ) ) ?>"/>
```

### ⚫ XSS — `inc/setup-wizard.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/setup-wizard.php
+++ b/inc/setup-wizard.php
@@ -279 +279 @@
+                                                            // FIX: esc_html( $price_from[ $i ] )   /* or esc_attr / wp_kses_post depending on context */
                                                             <input step="any" type="number" min="0" value="<?php echo esc_attr( $price_from[ $i ] ); ?>" name="tbds_price_from[]" class="tbds-price-from">
```

### ⚫ XSS — `inc/setup-wizard.php:286` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/setup-wizard.php
+++ b/inc/setup-wizard.php
@@ -286 +286 @@
+                                                            // FIX: esc_html( $price_to[ $i ] )   /* or esc_attr / wp_kses_post depending on context */
                                                             <input step="any" type="number" min="0" value="<?php echo esc_attr( $price_to[ $i ] ); ?>" name="tbds_price_to[]" class="tbds-price-to">
```

### ⚫ XSS — `inc/setup-wizard.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/setup-wizard.php
+++ b/inc/setup-wizard.php
@@ -306 +306 @@
+                                                    // FIX: esc_html( $plus_sale_value[ $i ] )   /* or esc_attr / wp_kses_post depending on context */
                                                     <input type="number" min="-1" step="any" value="<?php echo esc_attr( $plus_sale_value[ $i ] ); ?>" name="tbds_plus_sale_value[]" class="tbds-plus-sale-value">
```

### ⚫ XSS — `inc/setup-wizard.php:317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/setup-wizard.php
+++ b/inc/setup-wizard.php
@@ -317 +317 @@
+                                                    // FIX: esc_html( $plus_value[ $i ] )   /* or esc_attr / wp_kses_post depending on context */
                                                     <input type="number" min="0" step="any" value="<?php echo esc_attr( $plus_value[ $i ] ); ?>" name="tbds_plus_value[]" class="tbds-plus-value">
```

---

```
======================================
Round Summary

Target:          chinads-dropshipping-taobao-woocommerce
Version:         2.2.2
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 10
Root Cause:      printf( "<option value='%s' %s>%s</option>", esc_attr( $value ), selected( $save
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
