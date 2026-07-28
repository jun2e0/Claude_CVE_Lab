# Vulnerability Scan Report — `woofunnels-woocommerce-nmi-gateway` v2.5.0

- Generated: 2026-07-28 05:46:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `47cf20a8cb152f0ab8b3acb887f7df95fc4e24a5fe220a346475647a43451fb4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-nmi-gateway-woocommerce-payment-method-handler.php:355` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-nmi-gateway-woocommerce-payment-method-handler.php
+++ b/includes/class-nmi-gateway-woocommerce-payment-method-handler.php
@@ -355 +355 @@
+						// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 						NMI_Gateway_Woocommerce_Logger::log( "$message, Posted data: " . print_r( $_POST, true ) );
```

### 🟠 XSS — `lib/skyverge/woocommerce/class-sv-wc-framework-bootstrap.php:243` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/skyverge/woocommerce/class-sv-wc-framework-bootstrap.php
+++ b/lib/skyverge/woocommerce/class-sv-wc-framework-bootstrap.php
@@ -243 +243 @@
+		// FIX: esc_html( $_GET['sv_wc_framework_deactivate_newer'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo $_GET['sv_wc_framework_deactivate_newer'] > 1 ?
```

### 🟢 XSS — `includes/class-nmi-gateway-woocommerce-payment-method-handler.php:308` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-nmi-gateway-woocommerce-payment-method-handler.php
+++ b/includes/class-nmi-gateway-woocommerce-payment-method-handler.php
@@ -308 +308 @@
+// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 NMI_Gateway_Woocommerce_Logger::log( "XL NMI: For order id: $order_id, token in meta is: $order_token, payment object: " . print_r( $order->payment, true ) );
```

### 🟢 XSS — `includes/class-nmi-gateway-woocommerce-payment-method-handler.php:409` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-nmi-gateway-woocommerce-payment-method-handler.php
+++ b/includes/class-nmi-gateway-woocommerce-payment-method-handler.php
@@ -409 +409 @@
+// FIX: esc_html( $payment_obj )   /* or esc_attr / wp_kses_post depending on context */
 NMI_Gateway_Woocommerce_Logger::log( "Going to create customer_vault_id for the new card. Payment object: " . print_r( $payment_obj, true ) );
```

### 🟢 XSS — `includes/class-nmi-gateway-woocommerce-payment-method-handler.php:427` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-nmi-gateway-woocommerce-payment-method-handler.php
+++ b/includes/class-nmi-gateway-woocommerce-payment-method-handler.php
@@ -427 +427 @@
+// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 NMI_Gateway_Woocommerce_Logger::log( "Created customer vault id for order id: $order_id is: " . print_r( $customer_vault_id, true ) );
```

### ⚪ XSS — `includes/class-nmi-gateway-woocommerce-credit-card.php:583` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-nmi-gateway-woocommerce-credit-card.php
+++ b/includes/class-nmi-gateway-woocommerce-credit-card.php
@@ -583 +583 @@
+			// FIX: esc_html( $authorized_primary_order )   /* or esc_attr / wp_kses_post depending on context */
 			NMI_Gateway_Woocommerce_Logger::log( "XL NMI Primary Order authorized: $authorized_primary_order order payment object for order id: $order_id:" . print_r( $order->payment, true ) );
```

### ⚪ XSS — `lib/skyverge/woocommerce/payment-gateway/class-sv-wc-payment-gateway-hosted.php:871` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/skyverge/woocommerce/payment-gateway/class-sv-wc-payment-gateway-hosted.php
+++ b/lib/skyverge/woocommerce/payment-gateway/class-sv-wc-payment-gateway-hosted.php
@@ -871 +871 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->get_plugin()->log( sprintf( $message, print_r( $response, true ) ), $this->get_id() );
```

### ⚪ RCE — `lib/skyverge/woocommerce/payment-gateway/class-sv-wc-payment-gateway-plugin.php:1008` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `assert`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/skyverge/woocommerce/payment-gateway/class-sv-wc-payment-gateway-plugin.php
+++ b/lib/skyverge/woocommerce/payment-gateway/class-sv-wc-payment-gateway-plugin.php
@@ -1008 +1008 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 		assert( isset( $this->gateways[ $gateway_id ]['gateway_class_name'] ) );
```

---

```
======================================
Round Summary

Target:          woofunnels-woocommerce-nmi-gateway
Version:         2.5.0
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      NMI_Gateway_Woocommerce_Logger::log( "$message, Posted data: " . print_r( $_POST
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
