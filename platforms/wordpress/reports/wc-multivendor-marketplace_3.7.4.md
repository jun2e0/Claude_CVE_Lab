# Vulnerability Scan Report — `wc-multivendor-marketplace` v3.7.4

- Generated: 2026-07-22 10:19:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7461355e9aae32a96cfb1d04c2bfe270b9b40179a8e310a0a6351f7cc370a28f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 6 |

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

### 🟡 SSRF — `helpers/class-wcfmmp-store-setup.php:745` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/helpers/class-wcfmmp-store-setup.php
+++ b/helpers/class-wcfmmp-store-setup.php
@@ -745 +745 @@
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

### 🟣 BROKEN_ACCESS_CONTROL — `core/class-wcfmmp-ajax.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcfmmp-remove-cart-vendor-product`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wcfmmp_remove_cart_vendor_product() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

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
Version:         3.7.4
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 6
Root Cause:      else $refunded_tax = unserialize( $refunded_tax );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
