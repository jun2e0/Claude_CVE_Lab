# Vulnerability Scan Report — `wp-express-checkout` v2.4.8

- Generated: 2026-07-27 05:15:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1179aee18fff7ca197d987f79d6747f720aee39c5c105e9f2b6589f3b74a738d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 15 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 10 |
| ⚫ likely_false_positive | 19 |

## Findings (candidates / confirmed)

### 🟢 XSS — `admin/includes/class-products-meta-boxes.php:516` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-products-meta-boxes.php
+++ b/admin/includes/class-products-meta-boxes.php
@@ -516 +516 @@
+// FIX: esc_html( $current_val )   /* or esc_attr / wp_kses_post depending on context */
 <label><input type="radio" name="wpec_product_coupons_setting" value="2" <?php echo ( $current_val === '2' || $current_val === '' ) ? ' checked' : ''; ?>><?php echo __( 'Use Global Setting', 'wp-express-checkout' ); ?> </label>
```

### 🟢 SSRF — `includes/class-utils-downloads.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `curl_init`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $uri)]: taint reaches curl_init

**Suggested fix (diff):**

```diff
--- a/includes/class-utils-downloads.php
+++ b/includes/class-utils-downloads.php
@@ -139 +139 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 $ch = curl_init($uri); // Initialize cURL for this URI.
```

### 🟢 SSRF — `includes/class-utils-downloads.php:152` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $uri)]: taint reaches curl_exec

**Suggested fix (diff):**

```diff
--- a/includes/class-utils-downloads.php
+++ b/includes/class-utils-downloads.php
@@ -152 +152 @@
+// FIX: wp_http_validate_url( $header ) + host allowlist before the request
 $header = curl_exec($ch); // Retrieve the remote file header.
```

### 🟢 LFI — `includes/class-utils-downloads.php:208` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/class-utils-downloads.php
+++ b/includes/class-utils-downloads.php
@@ -208 +208 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = @fopen($file_path, "rb"); // Open source file.
```

### 🟢 HEADER_INJECTION — `includes/class-utils-downloads.php:224` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $file_path)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-utils-downloads.php
+++ b/includes/class-utils-downloads.php
@@ -224 +224 @@
+// FIX: strip CR/LF and sanitize before header( $mimetype )
 header("Content-Type: " . $mimetype);
```

### 🟢 XSS — `includes/class-utils-downloads.php:242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $file_path)]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/class-utils-downloads.php
+++ b/includes/class-utils-downloads.php
@@ -242 +242 @@
+// FIX: esc_html( $chunk )   /* or esc_attr / wp_kses_post depending on context */
 print($chunk); // Send the chunk on its way.
```

### 🟢 HEADER_INJECTION — `includes/class-utils-downloads.php:271` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $file_path)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-utils-downloads.php
+++ b/includes/class-utils-downloads.php
@@ -271 +271 @@
+// FIX: strip CR/LF and sanitize before header( $file_path )
 header('X-Sendfile: ' . $file_path);
```

### 🟢 OPEN_REDIRECT — `includes/class-utils.php:297` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $url)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/class-utils.php
+++ b/includes/class-utils.php
@@ -297 +297 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 header( 'Location: ' . $url );
```

### 🟢 HEADER_INJECTION — `includes/class-utils.php:297` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $url)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/class-utils.php
+++ b/includes/class-utils.php
@@ -297 +297 @@
+// FIX: strip CR/LF and sanitize before header( $url )
 header( 'Location: ' . $url );
```

### 🟢 XSS — `includes/class-utils.php:299` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-utils.php
+++ b/includes/class-utils.php
@@ -299 +299 @@
+// FIX: esc_html( $delay )   /* or esc_attr / wp_kses_post depending on context */
 echo '<meta http-equiv="refresh" content="' . $delay . ';url=' . $url . '" />';
```

### 🟢 SSRF — `includes/class-view-downloads.php:418` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $file_url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-view-downloads.php
+++ b/includes/class-view-downloads.php
@@ -418 +418 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_get( $file_url, $remote_get_args );
```

### 🟢 SSRF — `includes/class-view-downloads.php:422` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $file_url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-view-downloads.php
+++ b/includes/class-view-downloads.php
@@ -422 +422 @@
+// FIX: wp_http_validate_url( $err ) + host allowlist before the request
 wp_die( __( 'Error occurred when trying to fetch the file using wp_remote_get().', 'wp-express-checkout' ) . ' ' . $err );
```

### 🟢 XSS — `includes/integrations/simple-wp-membership/class-simple-wp-membership.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/integrations/simple-wp-membership/class-simple-wp-membership.php
+++ b/includes/integrations/simple-wp-membership/class-simple-wp-membership.php
@@ -47 +47 @@
+// FIX: esc_html( $current_val )   /* or esc_attr / wp_kses_post depending on context */
 echo \SwpmUtils::membership_level_dropdown( $current_val );
```

### 🟢 RCE — `lib/paypal/class-tthq-paypal-utility-functions.php:236` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/paypal/class-tthq-paypal-utility-functions.php
+++ b/lib/paypal/class-tthq-paypal-utility-functions.php
@@ -236 +236 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $log_text_method ) + allowlist
 call_user_func(PayPal_PPCP_Config::$log_text_method, $data, $success, $end);
```

### 🟢 RCE — `lib/paypal/class-tthq-paypal-utility-functions.php:246` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/paypal/class-tthq-paypal-utility-functions.php
+++ b/lib/paypal/class-tthq-paypal-utility-functions.php
@@ -246 +246 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $log_array_method ) + allowlist
 call_user_func(PayPal_PPCP_Config::$log_array_method, $data, $success, $end);
```

### ⚪ XSS — `admin/includes/class-orders-meta-boxes.php:367` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -367 +367 @@
+				// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="button wpec-order-action" data-action="resend_email" data-order="<?php echo $order->get_id() ?>" data-nonce="<?php echo wp_create_nonce( 'resend-email' ); ?>" href="#">
```

### ⚪ XSS — `admin/includes/class-orders-meta-boxes.php:375` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -375 +375 @@
+				// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="button wpec-order-action" data-action="reset_download_counts" data-order="<?php echo $order->get_id() ?>" data-nonce="<?php echo wp_create_nonce( 'reset-download-counts' ); ?>" href="#">
```

### ⚪ XSS — `admin/includes/class-orders-meta-boxes.php:390` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -390 +390 @@
+                    // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="button wpec-order-action" data-action="payment_refund" data-order="<?php echo $order->get_id() ?>" data-nonce="<?php echo wp_create_nonce( 'wpec-payment-refund' ); ?>" href="#">
```

### ⚪ XSS — `admin/includes/class-orders-meta-boxes.php:403` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -403 +403 @@
+				// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="button wpec-order-action" data-action="set_paid_and_send_email" data-order="<?php echo $order->get_id() ?>" data-nonce="<?php echo wp_create_nonce( 'set_paid_and_send_email' ); ?>" href="#">
```

### ⚪ XSS — `includes/class-coupons.php:337` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -337 +337 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="checkbox" name="wpec_coupon[active]"<?php echo ( ! $is_edit ) || ( $is_edit && $coupon['active'] ) ? 'checked' : ''; ?>>
```

### ⚪ XSS — `includes/class-coupons.php:363` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -363 +363 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="perc"<?php echo $is_edit && $coupon['discount_type'] === 'perc' ? ' selected' : ''; ?>><?php _e( 'Percent (%)', 'wp-express-checkout' ); ?></option>
```

### ⚪ XSS — `includes/class-coupons.php:364` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -364 +364 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="fixed"<?php echo $is_edit && $coupon['discount_type'] === 'fixed' ? ' selected' : ''; ?>><?php _e( 'Fixed amount', 'wp-express-checkout' ); ?></option>
```

### ⚪ XSS — `includes/class-coupons.php:400` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -400 +400 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input type="radio" name="wpec_coupon[only_for_allowed_products]" value="0"<?php echo ! $is_edit || ( $is_edit && ! $coupon['only_for_allowed_products'] ) ? ' checked' : ''; ?>> <?php _e( 'All products', 'wp-express-checkout' ); ?></label>
```

### ⚪ XSS — `includes/class-coupons.php:402` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -402 +402 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<label><input type="radio" name="wpec_coupon[only_for_allowed_products]" value="1"<?php echo $is_edit && $coupon['only_for_allowed_products'] ? ' checked' : ''; ?>> <?php _e( 'Specific Products Only', 'wp-express-checkout' ); ?></label>
```

### ⚪ XSS — `includes/class-coupons.php:403` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -403 +403 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<p class="wpec-coupons-available-products"<?php echo ( $is_edit && ! $coupon['only_for_allowed_products'] ) || ( ! $is_edit ) ? ' style="display: none;"' : ''; ?>>
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-orders-meta-boxes.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpec_add_order_note`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpec_add_order_note_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-orders-meta-boxes.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpec_delete_order_note`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpec_delete_order_note_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-utils-downloads.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $uri)]: taint reaches curl_exec

**Suggested fix (diff):**

```diff
--- a/includes/class-utils-downloads.php
+++ b/includes/class-utils-downloads.php
@@ -146 +146 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 curl_setopt($ch, CURLOPT_RETURNTRANSFER, true); // Return transfer as string on curl_exec().
```

### ⚫ SSRF — `includes/class-utils-downloads.php:312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_setopt_url`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $file_url)]: taint reaches curl_setopt_url

**Suggested fix (diff):**

```diff
--- a/includes/class-utils-downloads.php
+++ b/includes/class-utils-downloads.php
@@ -312 +312 @@
+// FIX: wp_http_validate_url( $ch ) + host allowlist before the request
 curl_setopt($ch, CURLOPT_URL, $file_url);
```

### ⚫ XSS — `admin/includes/class-orders-list.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-list.php
+++ b/admin/includes/class-orders-list.php
@@ -70 +70 @@
+				// FIX: esc_html( $_GET['order_date_from'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" autocomplete="off" id="order_date_from" name="order_date_from" class="" value="<?php echo isset($_GET['order_date_from']) ? esc_attr($_GET['order_date_from']) : ''; ?>" placeholder="<?php _e('From Date'); ?>" />
```

### ⚫ XSS — `admin/includes/class-orders-list.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-list.php
+++ b/admin/includes/class-orders-list.php
@@ -72 +72 @@
+				// FIX: esc_html( $_GET['order_date_to'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" autocomplete="off" id="order_date_to" name="order_date_to" class="" value="<?php echo isset($_GET['order_date_to']) ? esc_attr($_GET['order_date_to']) : ''; ?>" placeholder="<?php _e('To Date'); ?>" />
```

### ⚫ XSS — `admin/includes/class-orders-meta-boxes.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -224 +224 @@
+                    // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                     <td><?php echo esc_attr($order->get_id()); ?></td>
```

### ⚫ XSS — `admin/includes/class-orders-meta-boxes.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -228 +228 @@
+                    // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                     <td><?php echo esc_attr($order->get_capture_id()); ?></td>
```

### ⚫ XSS — `admin/includes/class-orders-meta-boxes.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -232 +232 @@
+                    // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                     <td><?php echo esc_attr(get_post_time( 'F j, Y, g:i a', false, $order->get_id() )); ?></td>
```

### ⚫ XSS — `admin/includes/class-orders-meta-boxes.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -236 +236 @@
+                    // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                     <td><?php echo esc_attr($order->get_currency()); ?></td>
```

### ⚫ XSS — `admin/includes/class-orders-meta-boxes.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -241 +241 @@
+                    // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                     <td><?php echo esc_attr($order->get_refund_date('F j, Y, g:i a')); ?></td>
```

### ⚫ XSS — `admin/includes/class-orders-meta-boxes.php:249` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -249 +249 @@
+                            // FIX: esc_html( $status_value )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="<?php echo esc_attr($status_value); ?>" <?php echo ($status_value == $order->get_status() ? 'selected' : ''); ?> ><?php esc_html_e($status_text); ?></option>
```

### ⚫ XSS — `admin/includes/class-orders-meta-boxes.php:290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-orders-meta-boxes.php
+++ b/admin/includes/class-orders-meta-boxes.php
@@ -290 +290 @@
+                        // FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
                         <td><?php echo esc_attr($order->get_ip_address()); ?></td>
```

### ⚫ XSS — `admin/views/settings-tabs/paypal-settings.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/settings-tabs/paypal-settings.php
+++ b/admin/views/settings-tabs/paypal-settings.php
@@ -45 +45 @@
+            // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
             href="<?php echo esc_url( WPEC_MENU_PARENT_SLUG . '&page=ppec-settings-page&action='.$_GET['action']. '&subtab=' . $subtab ); ?>"
```

### ⚫ XSS — `admin/views/settings-tabs/stripe-settings.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/settings-tabs/stripe-settings.php
+++ b/admin/views/settings-tabs/stripe-settings.php
@@ -24 +24 @@
+            // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
             href="<?php echo esc_url( WPEC_MENU_PARENT_SLUG . '&page=ppec-settings-page&action=' . $_GET['action'] . '&subtab=' . $subtab ); ?>"
```

### ⚫ XSS — `includes/class-coupons.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -354 +354 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" name="wpec_coupon[code]" value="<?php echo $is_edit ? esc_attr($coupon['code']) : ''; ?>">
```

### ⚫ XSS — `includes/class-coupons.php:361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -361 +361 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<input style="vertical-align: middle;" type="text" name="wpec_coupon[discount]" value="<?php echo $is_edit ? esc_attr($coupon['discount']) : ''; ?>">
```

### ⚫ XSS — `includes/class-coupons.php:372` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -372 +372 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="wpec_coupon[red_limit]"value="<?php echo $is_edit ? esc_attr($coupon['red_limit']) : 0; ?>">
```

### ⚫ XSS — `includes/class-coupons.php:379` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -379 +379 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="number" name="wpec_coupon[red_count]"value="<?php echo $is_edit ? esc_attr($coupon['red_count']) : 0; ?>">
```

### ⚫ XSS — `includes/class-coupons.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -386 +386 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="datepicker-input" type="text" name="wpec_coupon[start_date]"value="<?php echo $is_edit ? esc_attr($coupon['start_date']) : date( 'Y-m-d' ); ?>">
```

### ⚫ XSS — `includes/class-coupons.php:393` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-coupons.php
+++ b/includes/class-coupons.php
@@ -393 +393 @@
+				// FIX: esc_html( $is_edit )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="datepicker-input" type="text" name="wpec_coupon[exp_date]"value="<?php echo $is_edit ? esc_attr($coupon['exp_date']) : 0; ?>">
```

---

```
======================================
Round Summary

Target:          wp-express-checkout
Version:         2.4.8
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      27  FalsePositives(x-verified): 19
Root Cause:      <label><input type="radio" name="wpec_product_coupons_setting" value="2" <?php e
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
