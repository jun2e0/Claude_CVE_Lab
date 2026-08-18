# Vulnerability Scan Report — `wc-peach-payments-gateway` v4.0.7

- Generated: 2026-08-18 05:24:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c911f3abee8e00106f321f8592dfb0620aa6f637ab0f6bfa29e083a51716b7cd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 15 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class-token-add-handler.php:850` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -850 +850 @@
+				// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 				PP_Gateway_Logger::error( 'Peach add-card Checkout V2 return rejected for user #' . $user_id . ': no checkout ID was stored for this card return token. Posted payload: ' . print_r( $posted_return_payload, true ) );
```

### 🟢 XSS — `includes/class-order-utils.php:525` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $response)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-order-utils.php
+++ b/includes/class-order-utils.php
@@ -525 +525 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::warning( 'Peach Payments response missing result code for order #' . $order->get_id() . '. Order left unchanged. Response: ' . print_r( $response, true ) );
```

### 🟢 XSS — `includes/class-order-utils.php:636` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $response)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-order-utils.php
+++ b/includes/class-order-utils.php
@@ -636 +636 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::warning( 'Ignoring non-success Peach response for already paid order #' . $order->get_id() . '. Result code: ' . $status_code . '. Response: ' . print_r( $response, true ) );
```

### 🟢 XSS — `includes/class-peach-api.php:882` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $return_payload)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-peach-api.php
+++ b/includes/class-peach-api.php
@@ -882 +882 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::info( 'Peach hosted return signature-verified normalised result for order #' . $order->get_id() . ': ' . print_r( $result, true ) );
```

### 🟢 XSS — `includes/class-peach-api.php:1240` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $return_payload/$status_result)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-peach-api.php
+++ b/includes/class-peach-api.php
@@ -1240 +1240 @@
+// FIX: esc_html( $order )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::info( 'Peach hosted return Checkout V2 normalised result for order #' . $order->get_id() . ': ' . print_r( $result, true ) );
```

### 🟢 XSS — `includes/class-token-add-handler.php:884` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -884 +884 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::info( 'Peach add-card verified response for user #' . $user_id . ': ' . print_r( $response, true ) );
```

### 🟢 XSS — `includes/class-token-add-handler.php:889` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -889 +889 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::warning( 'Peach add-card registration failed for user #' . $user_id . '. Response: ' . print_r( $response, true ) );
```

### 🟢 XSS — `includes/class-token-add-handler.php:902` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -902 +902 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::error( 'Peach add-card return rejected for user #' . $user_id . ': merchant reference mismatch. Response: ' . print_r( $response, true ) );
```

### 🟢 XSS — `includes/class-token-add-handler.php:914` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -914 +914 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::error( 'Peach add-card return rejected for user #' . $user_id . ': amount mismatch. Response: ' . print_r( $response, true ) );
```

### 🟢 XSS — `includes/class-token-add-handler.php:922` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -922 +922 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::error( 'Peach add-card return rejected for user #' . $user_id . ': currency mismatch. Response: ' . print_r( $response, true ) );
```

### 🟢 XSS — `includes/class-token-add-handler.php:936` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -936 +936 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::error( 'Peach add-card return did not include a registrationId for user #' . $user_id . '. Response: ' . print_r( $response, true ) );
```

### 🟢 LFI — `includes/class-token-add-handler.php:936` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -936 +936 @@
+// FIX: use an allowlist; validate_file($user_id) and restrict to a known base dir
 PP_Gateway_Logger::error( 'Peach add-card return did not include a registrationId for user #' . $user_id . '. Response: ' . print_r( $response, true ) );
```

### 🟢 XSS — `includes/gateways/class-hosted-gateway.php:496` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-hosted-gateway.php
+++ b/includes/gateways/class-hosted-gateway.php
@@ -496 +496 @@
+// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::error( 'Peach hosted return Checkout V2 verification rejected for order #' . $order_id . ': ' . $checkout_check->get_error_message() . ' Return payload: ' . print_r( $posted_return_payload, true ) );
```

### 🟢 XSS — `includes/gateways/class-hosted-gateway.php:521` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-hosted-gateway.php
+++ b/includes/gateways/class-hosted-gateway.php
@@ -521 +521 @@
+// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::error( 'Peach hosted return verification failed for order #' . $order_id . ': ' . $result->get_error_message() . ' Posted checkoutId: ' . $posted_checkout_id . '. Posted transaction ID: ' . $posted_transaction_id . '. Posted payload: ' . print_r( $posted_return_payload, true ) );
```

### 🟢 XSS — `includes/gateways/class-hosted-gateway.php:532` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-hosted-gateway.php
+++ b/includes/gateways/class-hosted-gateway.php
@@ -532 +532 @@
+// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::error( 'Peach hosted return rejected for order #' . $order_id . ': ' . $validation->get_error_message() . ' Response: ' . print_r( $result, true ) );
```

### 🟢 XSS — `includes/gateways/class-hosted-gateway.php:560` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-hosted-gateway.php
+++ b/includes/gateways/class-hosted-gateway.php
@@ -560 +560 @@
+// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 PP_Gateway_Logger::error( 'Peach hosted return for order #' . $order_id . ' verified a successful payment but the WooCommerce order was not marked as paid/processed. Current order status: ' . $order->get_status() . '. Result: ' . print_r( $result, true ) );
```

### 🔵 XSS — `includes/class-token-add-handler.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches print_r, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -38 +38 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		PP_Gateway_Logger::error( "Add card POST. ".print_r($_POST, true) );
```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-token-add-handler.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_add_card is [PUBLIC | HIGH] with guard=pp_add_card_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-token-add-handler.php:98` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_get_registration_id is [PUBLIC | HIGH] with guard=pp_add_card_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-token-ajax-handler.php:16` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_delete_card is [PUBLIC | HIGH] with guard=pp_delete_card_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-ipn-handler.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-ipn-handler.php
+++ b/includes/class-ipn-handler.php
@@ -14 +14 @@
+		// FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
 		$raw_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/class-token-add-handler.php:828` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -828 +828 @@
+		// FIX: use an allowlist; validate_file($raw_return_body) and restrict to a known base dir
 		$raw_return_body       = (string) file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/class-webhook-handler.php:636` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-webhook-handler.php
+++ b/includes/class-webhook-handler.php
@@ -636 +636 @@
+		// FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
 		$raw_body               = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/gateways/class-hosted-gateway.php:421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-hosted-gateway.php
+++ b/includes/gateways/class-hosted-gateway.php
@@ -421 +421 @@
+		// FIX: use an allowlist; validate_file($raw_return_body) and restrict to a known base dir
 		$raw_return_body       = (string) file_get_contents( 'php://input' );
```

### ⚫ XSS — `includes/class-token-add-handler.php:858` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-token-add-handler.php
+++ b/includes/class-token-add-handler.php
@@ -858 +858 @@
+				// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 				PP_Gateway_Logger::error( 'Peach add-card Checkout V2 return rejected for user #' . $user_id . ': checkout ID mismatch. Expected: ' . sanitize_text_field( (string) $expected['checkout_id'] ) . '. Received: ' . sanitize_text_field( (string) $checkout_id ) . '. Posted payload: ' . print_r( $posted_return_payload, true ) );
```

---

```
======================================
Round Summary

Target:          wc-peach-payments-gateway
Version:         4.0.7
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      20  FalsePositives(x-verified): 5
Root Cause:      PP_Gateway_Logger::error( 'Peach add-card Checkout V2 return rejected for user #
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
