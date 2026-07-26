# Vulnerability Scan Report — `woo-paypal-gateway` v9.2.0

- Generated: 2026-07-26 06:46:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f685b5a8b31a87fc39009eef8e5b474b290c2f2fc043fac6f4ce5d5fd00ea15`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php:1001` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
+++ b/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
@@ -1001 +1001 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($this->paypal_order_api, array(
```

### 🟡 SSRF — `ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php:4635` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
+++ b/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
@@ -4635 +4635 @@
+// FIX: wp_http_validate_url( $this ) + host allowlist before the request
 $this->api_response = wp_remote_post($this->payment_tokens_url, $args);
```

### 🟡 SSRF — `ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php:4822` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
+++ b/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
@@ -4822 +4822 @@
+// FIX: wp_http_validate_url( $this ) + host allowlist before the request
 $this->api_response = wp_remote_post($this->payment_tokens_url, $args);
```

### 🟡 SSRF — `ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php:4956` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
+++ b/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
@@ -4956 +4956 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($this->payment_tokens_url, $args);
```

### ⚪ RCE — `includes/paypal-ipn/class-woo-paypal-gateway-ipn-handler.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/paypal-ipn/class-woo-paypal-gateway-ipn-handler.php
+++ b/includes/paypal-ipn/class-woo-paypal-gateway-ipn-handler.php
@@ -38 +38 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
                 call_user_func(array($this, 'payment_status_' . $posted['payment_status']), $order, $posted);
```

### ⚪ SSRF — `ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php:1228` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
+++ b/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
@@ -1228 +1228 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_post($this->paypal_order_api . $paypal_order_id . '/capture', array(
```

### ⚪ SSRF — `ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php:1407` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
+++ b/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
@@ -1407 +1407 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_request($this->paypal_order_api . $paypal_order_id, array(
```

### ⚪ SSRF — `ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php:1593` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
+++ b/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
@@ -1593 +1593 @@
+            // FIX: wp_http_validate_url( $response ) + host allowlist before the request
             $response = wp_remote_post($this->paypal_order_api . $paypal_order_id . '/authorize', array(
```

### ⚪ SSRF — `ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php:2282` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
+++ b/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
@@ -2282 +2282 @@
+            // FIX: wp_http_validate_url( $response ) + host allowlist before the request
             $response = wp_remote_request($this->paypal_order_api . $paypal_order_id, array(
```

### ⚪ SSRF — `ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php:4030` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
+++ b/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
@@ -4030 +4030 @@
+            // FIX: wp_http_validate_url( $response ) + host allowlist before the request
             $response = wp_remote_post($this->paypal_order_api . $paypal_order_id . $endpoint, array(
```

### ⚪ SSRF — `ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php:5313` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
+++ b/ppcp/includes/class-ppcp-paypal-checkout-for-woocommerce-request.php
@@ -5313 +5313 @@
+            // FIX: wp_http_validate_url( $response ) + host allowlist before the request
             $response = wp_remote_request($this->paypal_order_api . $paypal_order_id, array(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-woo-paypal-gateway.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpg_handle_review_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_review_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php
+++ b/ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php
@@ -277 +277 @@
+                    // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
                     return file_get_contents('php://input');
```

### ⚫ LFI — `ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php
+++ b/ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php
@@ -281 +281 @@
+                    // FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
                     $HTTP_RAW_POST_DATA = file_get_contents('php://input');
```

### ⚫ LFI — `ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php:691` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php
+++ b/ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php
@@ -691 +691 @@
+                // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
                 return file_get_contents('php://input');
```

### ⚫ LFI — `ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php:695` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php
+++ b/ppcp/includes/ppcp-paypal-checkout-for-woocommerce-function.php
@@ -695 +695 @@
+                // FIX: use an allowlist; validate_file($HTTP_RAW_POST_DATA) and restrict to a known base dir
                 $HTTP_RAW_POST_DATA = file_get_contents('php://input');
```

### ⚫ SSRF — `includes/class-woo-paypal-gateway.php:323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-woo-paypal-gateway.php
+++ b/includes/class-woo-paypal-gateway.php
@@ -323 +323 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, $args);
```

### ⚫ XSS — `includes/gateways/express-checkout-nvp/class-woo-paypal-gateway-express-checkout-helper.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/gateways/express-checkout-nvp/class-woo-paypal-gateway-express-checkout-helper.php
+++ b/includes/gateways/express-checkout-nvp/class-woo-paypal-gateway-express-checkout-helper.php
@@ -87 +87 @@
+                        // FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="add-to-cart" value="<?php echo esc_attr($product->get_id()); ?>" />
```

---

```
======================================
Round Summary

Target:          woo-paypal-gateway
Version:         9.2.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      12  FalsePositives(x-verified): 6
Root Cause:      $response = wp_remote_post($this->paypal_order_api, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
