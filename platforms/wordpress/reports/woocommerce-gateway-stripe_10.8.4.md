# Vulnerability Scan Report — `woocommerce-gateway-stripe` v10.8.4

- Generated: 2026-07-23 00:31:41Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `99f90ddf375c10695068f67ce5ec0ca4b0fe105530beeed9db7685d2c57ac445`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/abstracts/abstract-wc-stripe-payment-gateway.php:827` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $source_id)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wc-stripe-payment-gateway.php
+++ b/includes/abstracts/abstract-wc-stripe-payment-gateway.php
@@ -827 +827 @@
+			// FIX: esc_html( $source_object )   /* or esc_attr / wp_kses_post depending on context */
 			throw new WC_Stripe_Exception( print_r( $source_object, true ), $source_object->error->message );
```

### 🟠 XSS — `includes/payment-methods/class-wc-stripe-upe-payment-gateway.php:3913` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/payment-methods/class-wc-stripe-upe-payment-gateway.php
+++ b/includes/payment-methods/class-wc-stripe-upe-payment-gateway.php
@@ -3913 +3913 @@
+				// FIX: esc_html( $token )   /* or esc_attr / wp_kses_post depending on context */
 				throw new WC_Stripe_Exception( sprintf( 'New payment token is not an instance of WC_Payment_Token. Token: %s.', print_r( $token, true ) ) );
```

### 🟢 XSS — `includes/abstracts/abstract-wc-stripe-payment-gateway.php:1013` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wc-stripe-payment-gateway.php
+++ b/includes/abstracts/abstract-wc-stripe-payment-gateway.php
@@ -1013 +1013 @@
+// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 throw new WC_Stripe_Exception( print_r( $response, true ), $response->error->message );
```

### 🟢 XSS — `includes/class-wc-stripe-order-handler.php:135` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-stripe-order-handler.php
+++ b/includes/class-wc-stripe-order-handler.php
@@ -135 +135 @@
+// FIX: esc_html( $source_info )   /* or esc_attr / wp_kses_post depending on context */
 throw new WC_Stripe_Exception( print_r( $source_info, true ), $source_info->error->message );
```

### 🟢 XSS — `includes/class-wc-stripe-order-handler.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-stripe-order-handler.php
+++ b/includes/class-wc-stripe-order-handler.php
@@ -139 +139 @@
+// FIX: esc_html( $source_info )   /* or esc_attr / wp_kses_post depending on context */
 throw new WC_Stripe_Exception( print_r( $source_info, true ), __( 'Unable to process this payment, please try again or use alternative method.', 'woocommerce-gateway-stripe' ) );
```

### ⚪ XSS — `includes/abstracts/abstract-wc-stripe-payment-gateway.php:910` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wc-stripe-payment-gateway.php
+++ b/includes/abstracts/abstract-wc-stripe-payment-gateway.php
@@ -910 +910 @@
+		// FIX: esc_html( $payment_method )   /* or esc_attr / wp_kses_post depending on context */
 		throw new WC_Stripe_Exception( print_r( $payment_method, true ), $localized_message );
```

### ⚪ XSS — `includes/abstracts/abstract-wc-stripe-payment-gateway.php:1442` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-wc-stripe-payment-gateway.php
+++ b/includes/abstracts/abstract-wc-stripe-payment-gateway.php
@@ -1442 +1442 @@
+					// FIX: esc_html( $source_object )   /* or esc_attr / wp_kses_post depending on context */
 					PHP_EOL . 'Source object: ' . print_r( $source_object, true )
```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-stripe-webhook-handler.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-stripe-webhook-handler.php
+++ b/includes/class-wc-stripe-webhook-handler.php
@@ -137 +137 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input' );
```

### ⚫ SSRF — `includes/connect/class-wc-stripe-connect-api.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $path)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/connect/class-wc-stripe-connect-api.php
+++ b/includes/connect/class-wc-stripe-connect-api.php
@@ -196 +196 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response      = wp_remote_request( $url, $args );
```

### ⚫ XSS — `includes/admin/class-wc-stripe-admin-notices.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wc-stripe-admin-notices.php
+++ b/includes/admin/class-wc-stripe-admin-notices.php
@@ -137 +137 @@
+			// FIX: esc_html( $notice['class'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="' . esc_attr( $notice['class'] ) . '" style="' . esc_attr( $div_style ) . '">';
```

---

```
======================================
Round Summary

Target:          woocommerce-gateway-stripe
Version:         10.8.4
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      throw new WC_Stripe_Exception( print_r( $source_object, true ), $source_object->
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
