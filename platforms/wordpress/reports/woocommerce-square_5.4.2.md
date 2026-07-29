# Vulnerability Scan Report — `woocommerce-square` v5.4.2

- Generated: 2026-07-29 04:51:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `052521d9dfd13d26469feb948cf4407554e24ec4d821f9e4647919dc3b30cf09`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/Framework/Square_Helper.php:302` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Framework/Square_Helper.php
+++ b/includes/Framework/Square_Helper.php
@@ -302 +302 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST[ $key ] ) + allowlist
 		return isset( $_POST[ $key ] ) ? call_user_func( $sanitize_callback, wp_unslash( $_POST[ $key ] ) ) : '';
```

### 🟠 RCE — `includes/Framework/Square_Helper.php:322` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/Framework/Square_Helper.php
+++ b/includes/Framework/Square_Helper.php
@@ -322 +322 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_REQUEST[ $key ] ) + allowlist
 		return isset( $_REQUEST[ $key ] ) ? call_user_func( $sanitize_callback, wp_unslash( $_REQUEST[ $key ] ) ) : '';
```

### 🔵 XSS — `includes/Gateway.php:254` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Gateway.php
+++ b/includes/Gateway.php
@@ -254 +254 @@
+			// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 			$message .= print_r( wc_clean( wp_unslash( $_REQUEST['data'] ) ), true ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🔵 XSS — `includes/Gateway/Cash_App_Pay_Gateway.php:1318` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print_r, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Gateway/Cash_App_Pay_Gateway.php
+++ b/includes/Gateway/Cash_App_Pay_Gateway.php
@@ -1318 +1318 @@
+			// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 			$message .= print_r( wc_clean( wp_unslash( $_REQUEST['data'] ) ), true ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### ⚪ RCE — `includes/Framework/PaymentGateway/Payment_Gateway_Plugin.php:1033` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `assert`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Framework/PaymentGateway/Payment_Gateway_Plugin.php
+++ b/includes/Framework/PaymentGateway/Payment_Gateway_Plugin.php
@@ -1033 +1033 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 		assert( isset( $this->gateways[ $gateway_id ]['gateway_class_name'] ) );
```

### ⚪ XSS — `includes/Gateway/Gift_Card.php:525` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Gateway/Gift_Card.php
+++ b/includes/Gateway/Gift_Card.php
@@ -525 +525 @@
+			// FIX: esc_html( $payment_token )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="square-gift-card-application" <?php echo $payment_token ? 'style="display: none;"' : 'style="display: flex;"'; ?>>
```

### ⚪ XSS — `includes/Gateway/Gift_Card.php:536` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Gateway/Gift_Card.php
+++ b/includes/Gateway/Gift_Card.php
@@ -536 +536 @@
+			// FIX: esc_html( $payment_token )   /* or esc_attr / wp_kses_post depending on context */
 			<div class="square-gift-card-response" style="<?php echo $payment_token ? 'display: block;' : ''; ?>">
```

## Cross-verified false positives

### ⚫ XSS — `includes/Gateway/Digital_Wallet.php:1189` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Gateway/Digital_Wallet.php
+++ b/includes/Gateway/Digital_Wallet.php
@@ -1189 +1189 @@
+			// FIX: esc_html( $domain_name )   /* or esc_attr / wp_kses_post depending on context */
 			throw new \Exception( sprintf( 'Unable to verify domain %s - response = %s', esc_html( $domain_name ), esc_html( print_r( $parsed_response, true ) ) ) ); //phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### ⚫ XSS — `includes/Gateway/Gift_Card.php:583` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Gateway/Gift_Card.php
+++ b/includes/Gateway/Gift_Card.php
@@ -583 +583 @@
+				// FIX: esc_html( $payment_token )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="square-gift-card-payment-nonce" type="hidden" value="<?php echo esc_attr( $payment_token ); ?>" />
```

### ⚫ XSS — `includes/Handlers/Products.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Handlers/Products.php
+++ b/includes/Handlers/Products.php
@@ -254 +254 @@
+			// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 			$( 'select#dropdown_product_type' ).append( '<option value="synced-with-square" <?php echo $selected; ?>><?php echo esc_js( $label ); ?></option>' );
```

---

```
======================================
Round Summary

Target:          woocommerce-square
Version:         5.4.2
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      return isset( $_POST[ $key ] ) ? call_user_func( $sanitize_callback, wp_unslash(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
