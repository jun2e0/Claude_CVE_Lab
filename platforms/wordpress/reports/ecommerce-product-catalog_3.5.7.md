# Vulnerability Scan Report — `ecommerce-product-catalog` v3.5.7

- Generated: 2026-07-20 16:44:59Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `04e174d97094e9af4c8322cb0383718dfc130e21fcb76173e99db7e2f496eadf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 13 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🟣 authz_review | 9 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 15 |

## Findings (candidates / confirmed)

### 🟠 XSS — `functions/functions.php:1499` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $archive_template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/functions.php
+++ b/functions/functions.php
@@ -1499 +1499 @@
+	// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 	echo ic_get_to_hidden_field( $_GET, 'product_order' );
```

### 🟠 RCE — `includes/product-filter.php:489` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/product-filter.php
+++ b/includes/product-filter.php
@@ -489 +489 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $filter_value ) + allowlist
 				$filter_value     = is_array( $raw_filter_value ) ? array_map( $this->sanitization, $raw_filter_value ) : call_user_func( $this->sanitization, $raw_filter_value );
```

### 🟠 XSS — `includes/widgets/class-ic-product-size-filter.php:75` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/widgets/class-ic-product-size-filter.php
+++ b/includes/widgets/class-ic-product-size-filter.php
@@ -75 +75 @@
+				// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 				echo ic_get_to_hidden_field( $_GET, $hidden_fields );
```

### 🟠 XSS — `modules/cart/includes/cart/ic-cart.php:332` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/cart/ic-cart.php
+++ b/modules/cart/includes/cart/ic-cart.php
@@ -332 +332 @@
+		// FIX: esc_html( $product_price )   /* or esc_attr / wp_kses_post depending on context */
 		echo $product_price;
```

### 🟠 XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:504` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -504 +504 @@
+							// FIX: esc_html( $order_summary['total_net'] )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo price_format( $order_summary['total_net'] ); ?>
```

### 🟠 XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:516` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -516 +516 @@
+							// FIX: esc_html( $order_summary['tax'] )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo price_format( $order_summary['tax'] ); ?>
```

### 🟠 XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:526` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -526 +526 @@
+							// FIX: esc_html( $order_summary['handling'] )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo price_format( $order_summary['handling'] ); ?>
```

### 🟠 XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:536` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -536 +536 @@
+							// FIX: esc_html( $order_summary['price'] )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo price_format( $order_summary['price'] ); ?>
```

### 🟠 XSS — `modules/cart/includes/shopping-cart.php:72` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/shopping-cart.php
+++ b/modules/cart/includes/shopping-cart.php
@@ -72 +72 @@
+		// FIX: esc_html( $price )   /* or esc_attr / wp_kses_post depending on context */
 		echo $price;
```

### 🟠 XSS — `modules/cart/includes/shopping-cart.php:86` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/shopping-cart.php
+++ b/modules/cart/includes/shopping-cart.php
@@ -86 +86 @@
+	// FIX: esc_html( $raw )   /* or esc_attr / wp_kses_post depending on context */
 	echo shopping_cart_products( $raw );
```

### 🟠 XSS — `modules/cart/includes/variations/variations-ajax.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/variations/variations-ajax.php
+++ b/modules/cart/includes/variations/variations-ajax.php
@@ -43 +43 @@
+// FIX: esc_html( $price_modifier )   /* or esc_attr / wp_kses_post depending on context */
 echo $price_modifier;
```

### 🟠 XSS — `modules/cart/includes/variations/variations-details.php:60` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/variations/variations-details.php
+++ b/modules/cart/includes/variations/variations-details.php
@@ -60 +60 @@
+				// FIX: esc_html( $price_modifier )   /* or esc_attr / wp_kses_post depending on context */
 				echo html_entity_decode( $price_modifier );
```

### 🟠 XSS — `modules/price/widgets/price-filter-widget.php:72` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/price/widgets/price-filter-widget.php
+++ b/modules/price/widgets/price-filter-widget.php
@@ -72 +72 @@
+						// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 						echo ic_get_to_hidden_field( $_GET, array( 'min-price', 'max-price', 'price-range' ) );
```

### 🟡 SSRF — `includes/class-ic-epc-tracking.php:462` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ic-epc-tracking.php
+++ b/includes/class-ic-epc-tracking.php
@@ -462 +462 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 SSRF — `includes/extensions.php:1082` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/extensions.php
+++ b/includes/extensions.php
@@ -1082 +1082 @@
+// FIX: wp_http_validate_url( $connect ) + host allowlist before the request
 $connect = wp_remote_get(
```

### 🟢 FILE_UPLOAD — `includes/settings/csv.php:119` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/settings/csv.php
+++ b/includes/settings/csv.php
@@ -119 +119 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( move_uploaded_file( $tmp_name, $filepath ) ) {
```

### 🟢 FILE_UPLOAD — `modules/cart/ext/formbuilder/index.php:1159` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/modules/cart/ext/formbuilder/index.php
+++ b/modules/cart/ext/formbuilder/index.php
@@ -1159 +1159 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( move_uploaded_file( $tmp_name, $filepath ) ) {
```

### 🟢 XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:786` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -786 +786 @@
+// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type=hidden id="product_price_' . $page->ID . '" value="' . $price . '" />';
```

### 🟢 XSS — `templates/templates-functions.php:1455` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $archive_template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/templates/templates-functions.php
+++ b/templates/templates-functions.php
@@ -1455 +1455 @@
+// FIX: esc_html( $archive_template )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="product-list ' . $archive_template . ' ' . product_list_class( $archive_template ) . '" ' . product_list_attr() . '>' . $product_list . '</div>';
```

### 🟢 XSS — `templates/templates-functions.php:1463` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $archive_template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/templates/templates-functions.php
+++ b/templates/templates-functions.php
@@ -1463 +1463 @@
+// FIX: esc_html( $archive_template )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="product-list ' . product_list_class( $archive_template ) . '"><p>' . apply_filters( 'ic_catalog_not_found_message', $notfound_text ) . '</p></div>';
```

### 🟢 XSS — `templates/templates-functions.php:1472` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $archive_template)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/templates/templates-functions.php
+++ b/templates/templates-functions.php
@@ -1472 +1472 @@
+// FIX: esc_html( $archive_template )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="product-list ' . product_list_class( $archive_template ) . '"><p>' . apply_filters( 'ic_catalog_not_found_filters_message', $notfound_filters_text ) . '</p></div>';
```

### ⚪ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:173` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -173 +173 @@
+									// FIX: esc_html( $payment_details['date'] )   /* or esc_attr / wp_kses_post depending on context */
 									: <?php echo date( get_option( 'date_format' ), $payment_details['date'] ); ?></label>
```

### ⚪ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:211` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -211 +211 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					echo $this->get_fields( $post->ID, $payment_details );
```

### ⚪ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:244` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -244 +244 @@
+										// FIX: esc_html( $payment_details['vat_address'] )   /* or esc_attr / wp_kses_post depending on context */
 										name="payment_details_vat_address"><?php echo esc_texarea( $payment_details['vat_address'][0] ); ?>
```

### ⚪ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:247` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -247 +247 @@
+											// FIX: esc_html( $payment_details['vat_address'] )   /* or esc_attr / wp_kses_post depending on context */
 											echo '&#10;' . esc_texarea( $payment_details['vat_address'][1] ); }
```

### 🟣 BROKEN_ACCESS_CONTROL — `theme-product_adder_support.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hide_ic_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_hide_ic_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `theme-product_adder_support.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ic_add_catalog_shortcode`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_catalog_shortcode() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-ic-catalog-ajax.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ic_self_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_self_submit() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['ic_ajax'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/product-filters.php:575` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hide_empty_bar_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_empty_bar_message() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `templates/shortcode-catalog.php:91` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ic_assign_listing`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax assign_listing() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/cart/includes/orders/includes/save-order.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:change_order_name`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rename() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/cart/includes/customers/includes/transactions/customer-panel.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:customer_panel_password_reset`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax password_reset() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/settings/settings-functions.php:643` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ic_ajax_hide_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax ic_ajax_hide_message() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/settings/tooltips.php:237` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:implecode_wp_tooltip_dismiss_all`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax implecode_wp_tooltip_dismiss_all() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:543` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -543 +543 @@
+			// FIX: esc_html( $order_summary[ 'price' ] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php /* <div id="order_summary_price" class="order-total-price" style="display: inline-block;vertical-align: middle;"><?php echo price_format( $order_summary[ 'price' ] ) ?></div> */ ?>
```

### ⚫ SSRF — `includes/settings/class-ic-settings-search.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/settings/class-ic-settings-search.php
+++ b/includes/settings/class-ic-settings-search.php
@@ -294 +294 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get( 'https://implecode.com/?ic_docs_api_search=' . rawurlencode( $search_word ), $options );
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -157 +157 @@
+											// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 											value="<?php echo $name; ?>" <?php selected( $name, esc_attr( $payment_details['status'] ) ); ?> ><?php echo $status; ?></option>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -175 +175 @@
+										// FIX: esc_html( $payment_details['date'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo esc_attr( $payment_details['date'] ); ?>"/>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:189` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -189 +189 @@
+								// FIX: esc_html( $payment_details['currency'] )   /* or esc_attr / wp_kses_post depending on context */
 								<?php echo __( 'Currency', 'ecommerce-product-catalog' ) . ': ' . esc_attr( $payment_details['currency'] ); ?>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -191 +191 @@
+										// FIX: esc_html( $payment_details['currency'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo esc_attr( $payment_details['currency'] ); ?>"/>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -224 +224 @@
+										// FIX: esc_html( $payment_details['shipping_email'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo esc_attr( $payment_details['shipping_email'] ); ?>"/>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -233 +233 @@
+							// FIX: esc_html( $payment_details['vatid'] )   /* or esc_attr / wp_kses_post depending on context */
 							<td><?php echo htmlspecialchars( $payment_details['vatid'] ); ?></td>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:238` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -238 +238 @@
+										// FIX: esc_html( $payment_details['vat_name'] )   /* or esc_attr / wp_kses_post depending on context */
 										value="<?php echo htmlspecialchars( $payment_details['vat_name'] ); ?>"/></td>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -254 +254 @@
+							// FIX: esc_html( $payment_details['vat_ver_id'] )   /* or esc_attr / wp_kses_post depending on context */
 							<td><?php echo esc_attr( $payment_details['vat_ver_id'] ); ?></td>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:506` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -506 +506 @@
+									// FIX: esc_html( $order_summary['total_net'] )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr( $order_summary['total_net'] ); ?>"/>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:518` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -518 +518 @@
+									// FIX: esc_html( $order_summary['tax'] )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr( $order_summary['tax'] ); ?>"/>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:528` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -528 +528 @@
+									// FIX: esc_html( $order_summary['handling'] )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr( $order_summary['handling'] ); ?>"/>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -538 +538 @@
+									// FIX: esc_html( $order_summary['price'] )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr( $order_summary['price'] ); ?>"/>
```

### ⚫ XSS — `modules/cart/includes/orders/includes/register-digital-orders.php:554` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/cart/includes/orders/includes/register-digital-orders.php
+++ b/modules/cart/includes/orders/includes/register-digital-orders.php
@@ -554 +554 @@
+					// FIX: esc_html( $order_summary['email'] )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( $order_summary['email'] ); ?>"/>
```

---

```
======================================
Round Summary

Target:          ecommerce-product-catalog
Version:         3.5.7
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      34  FalsePositives(x-verified): 15
Root Cause:      echo ic_get_to_hidden_field( $_GET, 'product_order' );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
