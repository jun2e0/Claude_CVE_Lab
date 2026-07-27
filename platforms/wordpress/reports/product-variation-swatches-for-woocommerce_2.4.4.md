# Vulnerability Scan Report — `product-variation-swatches-for-woocommerce` v2.4.4

- Generated: 2026-07-27 05:42:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c7fa93085778948ae99009e6a72f1da9eb4e68bc6530d50378efa07a5bf3da1a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-thwvsf-admin.php:212` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:thwvs_deactivation_reason`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax thwvs_deactivation_reason() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/class-thwvsf-admin.php:1684` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin.php
+++ b/admin/class-thwvsf-admin.php
@@ -1684 +1684 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post('https://feedback.themehigh.in/api/add_feedbacks', array(
```

### ⚫ XSS — `admin/class-thwvsf-admin-settings-attributes.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin-settings-attributes.php
+++ b/admin/class-thwvsf-admin-settings-attributes.php
@@ -170 +170 @@
+		    			// FIX: esc_html( $label )   /* or esc_attr / wp_kses_post depending on context */
 		    			<div class="thwvs-template-box thwvs-attr-box search-elements" data-search_name="<?php echo esc_attr($label); ?>">
```

### ⚫ XSS — `admin/class-thwvsf-admin-settings-attributes.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin-settings-attributes.php
+++ b/admin/class-thwvsf-admin-settings-attributes.php
@@ -174 +174 @@
+		    					// FIX: esc_html( $label )   /* or esc_attr / wp_kses_post depending on context */
 		    					<p class="thwvs-label"><?php echo esc_html( $label ); ?></p>
```

### ⚫ XSS — `admin/class-thwvsf-admin-settings-attributes.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin-settings-attributes.php
+++ b/admin/class-thwvsf-admin-settings-attributes.php
@@ -176 +176 @@
+			    				// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 			    				<div class="thwvs-edit-element" data-block-name="<?php echo esc_attr( $name ); ?>" data-terms="<?php echo $term_props_json; ?>" onclick = 'thwvsfOpenAttributeForm(this,"<?php echo esc_attr( $attr_id ); ?>", "<?php echo esc_attr( $design_type ); ?>")'>
```

### ⚫ XSS — `admin/class-thwvsf-admin.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin.php
+++ b/admin/class-thwvsf-admin.php
@@ -370 +370 @@
+                    // FIX: esc_html( $taxonomy )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" name= "<?php echo'product_'.esc_attr($taxonomy) ; ?>" class="thpladmin-colorpick"/>
```

### ⚫ XSS — `admin/class-thwvsf-admin.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin.php
+++ b/admin/class-thwvsf-admin.php
@@ -382 +382 @@
+                        // FIX: esc_html( $taxonomy )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text"  name= "<?php echo'product_'.esc_attr($taxonomy ); ?>" class="thpladmin-colorpick" value="<?php echo esc_attr($term_type_field) ?>"/>
```

### ⚫ XSS — `admin/class-thwvsf-admin.php:404` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin.php
+++ b/admin/class-thwvsf-admin.php
@@ -404 +404 @@
+                        // FIX: esc_html( $taxonomy )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" class="i_index_media" name="product_<?php echo esc_attr($taxonomy) ?>" value="">
```

### ⚫ XSS — `admin/class-thwvsf-admin.php:429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin.php
+++ b/admin/class-thwvsf-admin.php
@@ -429 +429 @@
+                            // FIX: esc_html( $taxonomy )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="hidden" class="i_index_media"  name= "product_<?php echo esc_attr($taxonomy) ?>" value="">
```

### ⚫ XSS — `admin/class-thwvsf-admin.php:454` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin.php
+++ b/admin/class-thwvsf-admin.php
@@ -454 +454 @@
+                // FIX: esc_html( $taxonomy )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" class="i_label" name="product_<?php echo esc_attr($taxonomy) ?>" value="" />
```

### ⚫ XSS — `admin/class-thwvsf-admin.php:462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin.php
+++ b/admin/class-thwvsf-admin.php
@@ -462 +462 @@
+                    // FIX: esc_html( $taxonomy )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" class="i_label" name="product_<?php echo esc_attr($taxonomy) ?>" value="<?php echo esc_attr($value['term_type_field']) ?>" />
```

### ⚫ XSS — `admin/class-thwvsf-admin.php:550` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin.php
+++ b/admin/class-thwvsf-admin.php
@@ -550 +550 @@
+                            // FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
                             echo '<option value="' . esc_attr( $term->term_id ) . '" ' . wc_selected( has_term( absint( $term->term_id ), $taxonomy, $product_id ), true, false ) . '>' . esc_attr( apply_filters( 'woocommerce_product_attribute_term_name', $term->name, $term ) ) . '</option>';
```

### ⚫ XSS — `admin/class-thwvsf-admin.php:564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin.php
+++ b/admin/class-thwvsf-admin.php
@@ -564 +564 @@
-                <button class="button fr plus thwvsf_add_new_attribute"  data-attr_taxonomy="<?php echo esc_attr($taxonomy); ?>"  data-attr_type="<?php echo esc_attr($attr_type )?>"  data-dialog_title="<?php printf( esc_html__( 'Add new %s', 'product-variation-swatches-for-woocommerce' ), esc_attr($attribute_taxonomy->attribute_label ) ) ?>">  <?php esc_html_e( 'Add new', 'product-variation-swatches-for-woocommerce' ); ?>  </button> 
+                // FIX: esc_html( $taxonomy )   /* or esc_attr / wp_kses_post depending on context */
+                <button class="button fr plus thwvsf_add_new_attribute"  data-attr_taxonomy="<?php echo esc_attr($taxonomy); ?>"  data-attr_type="<?php echo esc_attr($attr_type )?>"  data-dialog_title="<?php printf( esc_html__( 'Add new %s', 'product-variation-swatches-for-woocommerce' ), esc_attr($attribute_taxonomy->attribute_label ) ) ?>">  <?php esc_html_e( 'Add new', 'product-variation-swatches-for-woocommerce' ); ?>  </button>
```

### ⚫ XSS — `admin/class-thwvsf-admin.php:564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-thwvsf-admin.php
+++ b/admin/class-thwvsf-admin.php
@@ -564 +564 @@
-                <button class="button fr plus thwvsf_add_new_attribute"  data-attr_taxonomy="<?php echo esc_attr($taxonomy); ?>"  data-attr_type="<?php echo esc_attr($attr_type )?>"  data-dialog_title="<?php printf( esc_html__( 'Add new %s', 'product-variation-swatches-for-woocommerce' ), esc_attr($attribute_taxonomy->attribute_label ) ) ?>">  <?php esc_html_e( 'Add new', 'product-variation-swatches-for-woocommerce' ); ?>  </button> 
+                // FIX: esc_html( $taxonomy )   /* or esc_attr / wp_kses_post depending on context */
+                <button class="button fr plus thwvsf_add_new_attribute"  data-attr_taxonomy="<?php echo esc_attr($taxonomy); ?>"  data-attr_type="<?php echo esc_attr($attr_type )?>"  data-dialog_title="<?php printf( esc_html__( 'Add new %s', 'product-variation-swatches-for-woocommerce' ), esc_attr($attribute_taxonomy->attribute_label ) ) ?>">  <?php esc_html_e( 'Add new', 'product-variation-swatches-for-woocommerce' ); ?>  </button>
```

---

```
======================================
Round Summary

Target:          product-variation-swatches-for-woocommerce
Version:         2.4.4
Finding:         broken_access_control via authed-ajax:thwvs_deactivation_reason
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 13
Root Cause:      wp_ajax_thwvs_deactivation_reason -> thwvs_deactivation_reason()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
