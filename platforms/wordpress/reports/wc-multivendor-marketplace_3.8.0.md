# Vulnerability Scan Report — `wc-multivendor-marketplace` v3.8.0

- Generated: 2026-08-12 06:18:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ca4aaeb7fa9ab0657e250a159d8c2147a69dddea3add732195762a49ae4668d9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 23 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 7 |

> Knowledge base has 11 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `controllers/refund/wcfmmp-controller-refund-requests.php:175` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/refund/wcfmmp-controller-refund-requests.php
+++ b/controllers/refund/wcfmmp-controller-refund-requests.php
@@ -175 +175 @@
+// FIX: json_decode($refunded_tax) OR unserialize($refunded_tax, ['allowed_classes' => false])
 else $refunded_tax = unserialize( $refunded_tax );
```

### 🟡 SSRF — `helpers/class-wcfmmp-store-setup.php:756` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/helpers/class-wcfmmp-store-setup.php
+++ b/helpers/class-wcfmmp-store-setup.php
@@ -756 +756 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response    = wp_remote_post(
```

### 🟢 XSS — `includes/wcfm-stripe/class-wcfm-stripe-order-handler.php:110` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/wcfm-stripe/class-wcfm-stripe-order-handler.php
+++ b/includes/wcfm-stripe/class-wcfm-stripe-order-handler.php
@@ -110 +110 @@
+// FIX: esc_html( $source_info )   /* or esc_attr / wp_kses_post depending on context */
 throw new Exception( print_r( $source_info, true ), $source_info->error->message );
```

### 🟢 XSS — `includes/wcfm-stripe/class-wcfm-stripe-order-handler.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/wcfm-stripe/class-wcfm-stripe-order-handler.php
+++ b/includes/wcfm-stripe/class-wcfm-stripe-order-handler.php
@@ -114 +114 @@
+// FIX: esc_html( $source_info )   /* or esc_attr / wp_kses_post depending on context */
 throw new Exception( print_r( $source_info, true ), __( 'Unable to process this payment, please try again or use alternative method.', 'wc-multivendor-marketplace' ) );
```

### 🟢 OPTIONS_WRITE — `includes/wcfm-stripe/class-wcfmmp-stripe-webhook-handler.php:554` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $event_id)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/wcfm-stripe/class-wcfmmp-stripe-webhook-handler.php
+++ b/includes/wcfm-stripe/class-wcfmmp-stripe-webhook-handler.php
@@ -554 +554 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( self::PROCESSED_OPTION, $processed, false );
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/class-wcfmmp-ajax.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcfmmp_stores_list_map_markers`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wcfmmp_stores_list_map_markers() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/class-wcfmmp-ajax.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcfmmp-remove-cart-vendor-product`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wcfmmp_remove_cart_vendor_product() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/refund/wcfmmp-controller-refund-requests.php:67` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $filtered_refund_requests_count reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/refund/wcfmmp-controller-refund-requests.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wcfm_refund_requests_array reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/reviews/wcfmmp-controller-reviews.php:55` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wcfm_review_items reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `controllers/reviews/wcfmmp-controller-reviews.php:68` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $wcfm_reviews_array reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/shipping/wcfmmp-view-shipping-info.php:11` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=_wcfmmp_processing_time)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/reviews/wcfmmp-controller-reviews-submit.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_wcfmmp_total_review_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/reviews/wcfmmp-controller-reviews-submit.php:102` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_wcfmmp_total_review_rating, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/reviews/wcfmmp-controller-reviews-submit.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_wcfmmp_avg_review_rating, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfmmp-admin.php:639` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_wcfmmp_commission, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfmmp-admin.php:867` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_wcfmmp_commission, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfmmp-product.php:111` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=product_ids, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfmmp-reviews.php:745` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_wcfmmp_total_review_count, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfmmp-reviews.php:751` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_wcfmmp_total_review_rating, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfmmp-reviews.php:754` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_wcfmmp_avg_review_rating, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfmmp-settings.php:1037` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wcfmmp_wirecard_token_generator, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `core/class-wcfmmp-vendor.php:2090` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `helpers/class-wcfmmp-store-setup.php:1208` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=store_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `helpers/class-wcfmmp-store-setup.php:1209` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wcfmmp_store_name, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `helpers/class-wcfmmp-store-setup.php:1216` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_store_description, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `helpers/class-wcfmmp-store-setup.php:1350` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=wcfm_seo_vendor_options, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/payment-gateways/class-wcfmmp-gateway-wirecard.php:749` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=vendor_wirecard_token, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/payment-gateways/class-wcfmmp-gateway-wirecard.php:750` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=vendor_wirecard_account, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/wcfm-stripe/class-wcfmmp-stripe-payment-engine.php:576` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=wcfmmp_stripe_split_pay_customer_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/wcfm-stripe/class-wcfmmp-stripe-webhook-handler.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/wcfm-stripe/class-wcfmmp-stripe-webhook-handler.php
+++ b/includes/wcfm-stripe/class-wcfmmp-stripe-webhook-handler.php
@@ -100 +100 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `helpers/wcfmmp-core-functions.php:873` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/helpers/wcfmmp-core-functions.php
+++ b/helpers/wcfmmp-core-functions.php
@@ -873 +873 @@
+				// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 				$raw_post_data = file_get_contents( "php://input" );
```

### ⚫ SQLI — `core/class-wcfmmp-product-multivendor.php:567` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfmmp-product-multivendor.php
+++ b/core/class-wcfmmp-product-multivendor.php
@@ -567 +567 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $product_metas )   /* never interpolate raw */
 					$product_metas = $wpdb->get_results($wpdb->prepare($sql, $product_ids));
```

### ⚫ SQLI — `core/class-wcfmmp-product-multivendor.php:605` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/class-wcfmmp-product-multivendor.php
+++ b/core/class-wcfmmp-product-multivendor.php
@@ -605 +605 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $product_metas )   /* never interpolate raw */
 					$product_metas = $wpdb->get_results($wpdb->prepare($sql, $product_ids));
```

### ⚫ XSS — `views/product-geolocate/wcfmmp-view-product-lists-search-form.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/product-geolocate/wcfmmp-view-product-lists-search-form.php
+++ b/views/product-geolocate/wcfmmp-view-product-lists-search-form.php
@@ -39 +39 @@
+		// FIX: esc_html( $radius_addr )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" id="wcfmmp_radius_addr" name="radius_addr" class="wcfmmp-radius-addr" placeholder="<?php esc_attr_e( 'Insert your address ..', 'wc-multivendor-marketplace' ); ?>" value="<?php echo esc_html($radius_addr); ?>" />
```

### ⚫ XSS — `views/product-geolocate/wcfmmp-view-product-lists-search-form.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/product-geolocate/wcfmmp-view-product-lists-search-form.php
+++ b/views/product-geolocate/wcfmmp-view-product-lists-search-form.php
@@ -48 +48 @@
+	// FIX: esc_html( $radius_lat )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" id="wcfmmp_radius_lat" name="radius_lat" value="<?php echo esc_attr($radius_lat); ?>">
```

### ⚫ XSS — `views/product-geolocate/wcfmmp-view-product-lists-search-form.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/product-geolocate/wcfmmp-view-product-lists-search-form.php
+++ b/views/product-geolocate/wcfmmp-view-product-lists-search-form.php
@@ -49 +49 @@
+	// FIX: esc_html( $radius_lng )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" id="wcfmmp_radius_lng" name="radius_lng" value="<?php echo esc_attr($radius_lng); ?>">
```

---

```
======================================
Round Summary

Target:          wc-multivendor-marketplace
Version:         3.8.0
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      30  FalsePositives(x-verified): 7
Root Cause:      else $refunded_tax = unserialize( $refunded_tax );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
