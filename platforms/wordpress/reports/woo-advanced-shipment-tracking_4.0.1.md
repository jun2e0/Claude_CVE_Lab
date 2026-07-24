# Vulnerability Scan Report — `woo-advanced-shipment-tracking` v4.0.1

- Generated: 2026-07-24 11:01:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `45c86d7bbaa91edef3eda07a51e4fff49fbfdb74fd353a790e200d6a600b29e7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 30 |

## Cross-verified false positives

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:393` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -393 +393 @@
+							// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="<?php echo esc_attr( $id ); ?>" value="0">
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -394 +394 @@
+							// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $id ); ?>" type="checkbox" class="zui-checkbox__input" value="1" <?php checked( $checked, true ); ?>>
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -429 +429 @@
+							// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="<?php echo esc_attr( $id ); ?>" value="0">
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:430` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -430 +430 @@
+							// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 							<input id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $id ); ?>" type="checkbox" class="zui-toggle__input ast-settings-toggle" value="1" <?php checked( $checked, true ); ?> <?php disabled( $disabled, true ); ?>>
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -452 +452 @@
+							// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 							<label class="zui-radio-card <?php echo esc_attr( $id ); ?><?php echo ( (string) $current === (string) $key ) ? ' is-selected' : ''; ?>" for="<?php echo esc_attr( $id . '_' . $key ); ?>">
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -453 +453 @@
+								// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="radio" id="<?php echo esc_attr( $id . '_' . $key ); ?>" name="<?php echo esc_attr( $id ); ?>" class="<?php echo esc_attr( $id ); ?> zui-radio-card__input" value="<?php echo esc_attr( $key ); ?>" <?php checked( (string) $current, (string) $key ); ?>>
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -486 +486 @@
+							// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 							<select multiple id="<?php echo esc_attr( $id ); ?>" name="<?php echo esc_attr( $id ); ?>[]" class="zui-ms__native" hidden>
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:539` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -539 +539 @@
+									// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="hidden" name="<?php echo esc_attr( $id ); ?>[<?php echo esc_attr( $key ); ?>]" value="0">
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -540 +540 @@
+									// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="checkbox" name="<?php echo esc_attr( $id ); ?>[<?php echo esc_attr( $key ); ?>]" class="zui-checkbox__input" value="1" <?php checked( $checked, true ); ?>>
```

### ⚫ SQLI — `includes/class-wc-advanced-shipment-tracking-admin.php:1249` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1249 +1249 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $shippment_provider )   /* never interpolate raw */
 		$shippment_provider = $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %1s WHERE provider_name = %s', $this->table, $tracking_provider ) );
```

### ⚫ SQLI — `includes/class-wc-advanced-shipment-tracking-admin.php:1252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1252 +1252 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $shippment_provider )   /* never interpolate raw */
 			$shippment_provider = $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %1s WHERE ts_slug = %s', $this->table, $tracking_provider ) );
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1258 +1258 @@
+			// FIX: esc_html( $order_number )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<li class="invalid_order_id_error">Failed - Invalid Order Id - Order ' . esc_html( $order_number ) . '</li>';
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1263 +1263 @@
+			// FIX: esc_html( $order_number )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<li class="shipping_provider_error">Failed - Invalid Shipping Provider - Order ' . esc_html( $order_number ) . '</li>';
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1268 +1268 @@
+			// FIX: esc_html( $order_number )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<li class="tracking_number_error">Failed - Empty Tracking Number - Order ' . esc_html( $order_number ) . '</li>';
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1273 +1273 @@
+			// FIX: esc_html( $order_number )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<li class="tracking_number_error">Failed - Invalid Tracking Number - Order ' . esc_html( $order_number ) . '</li>';
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1278 +1278 @@
+			// FIX: esc_html( $order_number )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<li class="empty_date_shipped_error">Failed - Empty Date Shipped - Order ' . esc_html( $order_number ) . '</li>';
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1283 +1283 @@
+			// FIX: esc_html( $order_number )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<li class="invalid_date_shipped_error">Failed - Invalid Date Shipped - Order ' . esc_html( $order_number ) . '</li>';
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1339 +1339 @@
+			// FIX: esc_html( $order_number )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<li class="success">Success - added tracking info to Order ' . esc_html( $order_number ) . '</li>';
```

### ⚫ SQLI — `includes/class-wc-advanced-shipment-tracking-admin.php:1505` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1505 +1505 @@
-			$totla_shipping_provider = $wpdb->get_row( $wpdb->prepare( 'SELECT COUNT(*) as total_providers FROM %1s WHERE ( provider_name LIKE %s OR shipping_country_name LIKE %s) AND ( display_in_order = 1 )', $this->table, '%%' . $search_term . '%%', '%' . $search_term . '%' ) );			
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $totla_shipping_provider )   /* never interpolate raw */
+			$totla_shipping_provider = $wpdb->get_row( $wpdb->prepare( 'SELECT COUNT(*) as total_providers FROM %1s WHERE ( provider_name LIKE %s OR shipping_country_name LIKE %s) AND ( display_in_order = 1 )', $this->table, '%%' . $search_term . '%%', '%' . $search_term . '%' ) );
```

### ⚫ SQLI — `includes/class-wc-advanced-shipment-tracking-admin.php:1506` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1506 +1506 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $shippment_providers )   /* never interpolate raw */
 			$shippment_providers = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %1s WHERE ( provider_name LIKE %s OR shipping_country_name LIKE %s) AND ( display_in_order = 1 ) ORDER BY shipping_default ASC, display_in_order DESC, trackship_supported DESC, id ASC LIMIT %4$d, %5$d', $this->table, '%%' . $search_term . '%%', '%' . $search_term . '%', $offset, $items_per_page ) );
```

### ⚫ SQLI — `includes/class-wc-advanced-shipment-tracking-admin.php:1760` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1760 +1760 @@
-		$shippment_provider = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %1s WHERE id=%d', $this->table, $id ) );		
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $shippment_provider )   /* never interpolate raw */
+		$shippment_provider = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM %1s WHERE id=%d', $this->table, $id ) );
```

### ⚫ SQLI — `includes/class-wc-advanced-shipment-tracking-admin.php:1804` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1804 +1804 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $added_provider )   /* never interpolate raw */
 		$added_provider = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}woo_shippment_provider WHERE provider_name LIKE %s AND ( display_in_order = 1 ) AND ( shipping_default = 1 ) ORDER BY shipping_default ASC, trackship_supported DESC, id ASC", '%%' . $search . '%%' ) );
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1861` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1861 +1861 @@
+					// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 					<?php esc_html_e( 'Page', 'woo-advanced-shipment-tracking' ); ?> <strong><?php echo esc_html( $page ); ?></strong> <?php esc_html_e( 'of', 'woo-advanced-shipment-tracking' ); ?> <span><?php echo esc_html( $total_pages ); ?></span>
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1863` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1863 +1863 @@
+				// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 				<button data-number="<?php echo esc_html( $page - 1 ); ?>" data-side="left" class="dashicons dashicons-arrow-left-alt arrow_pagination" <?php esc_html_e( $prev_disabled ); ?>></button>
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1864` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1864 +1864 @@
+				// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 				<button data-number="<?php echo esc_html( $page + 1 ); ?>" data-side="right" class="dashicons dashicons-arrow-right-alt arrow_pagination" <?php esc_html_e( $next_disabled ); ?>></button>
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1924` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1924 +1924 @@
+					// FIX: esc_html( $provider )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo esc_attr( $provider->ts_slug ); ?>" <?php echo esc_attr( isset( $_GET['_shop_order_shipping_provider'] ) ? selected( $provider->ts_slug, wc_clean( $_GET['_shop_order_shipping_provider'] ), false ) : '' ); ?>>
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:1941` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -1941 +1941 @@
+				// FIX: esc_html( $provider )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr( $provider->ts_slug ); ?>" <?php echo esc_attr( isset( $_GET['_shop_order_shipping_provider'] ) ? selected( $provider->ts_slug, wc_clean( $_GET['_shop_order_shipping_provider'] ), false ) : '' ); ?>>
```

### ⚫ SQLI — `includes/class-wc-advanced-shipment-tracking-admin.php:2002` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -2002 +2002 @@
-		$tracking_provider = $wpdb->get_var( $wpdb->prepare( 'SELECT ts_slug FROM %1s WHERE provider_name = %s', $this->table, $tracking_provider_name ) );				
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $tracking_provider )   /* never interpolate raw */
+		$tracking_provider = $wpdb->get_var( $wpdb->prepare( 'SELECT ts_slug FROM %1s WHERE provider_name = %s', $this->table, $tracking_provider_name ) );
```

### ⚫ XSS — `includes/class-wc-advanced-shipment-tracking-admin.php:2020` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking-admin.php
+++ b/includes/class-wc-advanced-shipment-tracking-admin.php
@@ -2020 +2020 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_kses_post( $this->shipping_pagination_fun( 1, $search_term ) );
```

### ⚫ SQLI — `includes/class-wc-advanced-shipment-tracking.php:1229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-advanced-shipment-tracking.php
+++ b/includes/class-wc-advanced-shipment-tracking.php
@@ -1229 +1229 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $trackship_supported )   /* never interpolate raw */
 		$trackship_supported = $wpdb->get_var( $wpdb->prepare( 'SELECT trackship_supported FROM %1s WHERE ts_slug = %s', $this->table, $tracking_provider ) );
```

---

```
======================================
Round Summary

Target:          woo-advanced-shipment-tracking
Version:         4.0.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 30
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
