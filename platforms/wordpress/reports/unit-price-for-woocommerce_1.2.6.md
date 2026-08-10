# Vulnerability Scan Report — `unit-price-for-woocommerce` v1.2.6

- Generated: 2026-08-10 03:29:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `678cef36711fc97782f29d71633a1564614895474af2d273f6bfec8c26136dfb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 5 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### ⚪ XSS — `unit-price-for-woocommerce.php:1307` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/unit-price-for-woocommerce.php
+++ b/unit-price-for-woocommerce.php
@@ -1307 +1307 @@
+				// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<span class="quantity-suffix">' . $product->get_meta( '_upw_quantity_suffix' ) . '</span>';
```

### ⚪ XSS — `unit-price-for-woocommerce.php:1463` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/unit-price-for-woocommerce.php
+++ b/unit-price-for-woocommerce.php
@@ -1463 +1463 @@
+				// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="subtotal" style="display: inline-block;">' . apply_filters( 'upw_product_subtotal_label', __( 'Total:', 'woocommerce' ), $product ) . ' <span></span></div>';
```

### ⚪ XSS — `unit-price-for-woocommerce.php:1469` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/unit-price-for-woocommerce.php
+++ b/unit-price-for-woocommerce.php
@@ -1469 +1469 @@
+							// FIX: esc_html( $base_selector )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo $base_selector; ?>.find( '#subtotal > span' ).html( '<?php echo $price_prefix; ?>' + ( '<?php echo wc_get_price_to_display( $product ); ?>' * $( this ).val() ).toFixed( <?php echo wc_get_price_decimals(); ?> ).replace( '.', '<?php echo $decimal_seperator; ?>' ) + '<?php echo $price_suffix; ?>' );
```

### ⚪ XSS — `unit-price-for-woocommerce.php:1473` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/unit-price-for-woocommerce.php
+++ b/unit-price-for-woocommerce.php
@@ -1473 +1473 @@
+						// FIX: esc_html( $base_selector )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo $base_selector; ?>.find( '#subtotal > span' ).html( '<?php echo $price_prefix; ?>' + ( '<?php echo wc_get_price_to_display( $product ); ?>' * $( this ).val() ).toFixed( <?php echo wc_get_price_decimals(); ?> ).replace( '.', '<?php echo $decimal_seperator; ?>' ) + '<?php echo $price_suffix; ?>' );
```

### ⚪ XSS — `unit-price-for-woocommerce.php:1490` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/unit-price-for-woocommerce.php
+++ b/unit-price-for-woocommerce.php
@@ -1490 +1490 @@
+				// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="subtotal" style="display: inline-block;">' . apply_filters( 'upw_product_subtotal_label', __( 'Total:', 'woocommerce' ), $product ) . '<span></span></div><div id=product_price style="display: none;"><span>' . wc_get_price_to_display( $product ) . '</span></div>';
```

## Cross-verified false positives

### ⚫ XSS — `unit-price-for-woocommerce.php:1149` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/unit-price-for-woocommerce.php
+++ b/unit-price-for-woocommerce.php
@@ -1149 +1149 @@
+					// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 					<button type="submit" class="single_add_to_cart_button button"><?php echo esc_html( $product->single_add_to_cart_text() ); ?></button>
```

### ⚫ XSS — `unit-price-for-woocommerce.php:1150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/unit-price-for-woocommerce.php
+++ b/unit-price-for-woocommerce.php
@@ -1150 +1150 @@
+					// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="add-to-cart" value="<?php echo absint( $product->get_id() ); ?>" />
```

### ⚫ XSS — `unit-price-for-woocommerce.php:1151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/unit-price-for-woocommerce.php
+++ b/unit-price-for-woocommerce.php
@@ -1151 +1151 @@
+					// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="product_id" value="<?php echo absint( $product->get_id() ); ?>" />
```

---

```
======================================
Round Summary

Target:          unit-price-for-woocommerce
Version:         1.2.6
Finding:         xss via echo
Status:          needs_review
Candidates:      5  FalsePositives(x-verified): 3
Root Cause:      echo '<span class="quantity-suffix">' . $product->get_meta( '_upw_quantity_suffi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
