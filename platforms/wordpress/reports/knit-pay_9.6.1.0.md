# Vulnerability Scan Report — `knit-pay` v9.6.1.0

- Generated: 2026-07-25 02:55:16Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `213b75456c185b04f94c28bf21a6d1e13f06218d5d7962b1f0da69b96d116baf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 XSS — `gateways/EBS/Gateway.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/EBS/Gateway.php
+++ b/gateways/EBS/Gateway.php
@@ -177 +177 @@
+		// FIX: esc_html( $payment )   /* or esc_attr / wp_kses_post depending on context */
 		$payment->add_note( 'EBS Response: <pre>' . print_r( $posted_data, true ) . '</pre>' );
```

### 🟠 RCE — `gateways/Nafezly/Gateway.php:241` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/gateways/Nafezly/Gateway.php
+++ b/gateways/Nafezly/Gateway.php
@@ -241 +241 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $is_webhook ) + allowlist
 				$is_webhook = call_user_func( $this->args['webhook_detector'], $request_data );
```

### 🟢 XSS — `gateways/Fygaro/Listener.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/gateways/Fygaro/Listener.php
+++ b/gateways/Fygaro/Listener.php
@@ -80 +80 @@
+// FIX: esc_html( $note )   /* or esc_attr / wp_kses_post depending on context */
 $note = '<strong>Fygaro Webhook Response:</strong><br><pre>' . print_r( $data, true ) . '</pre>';
```

### 🟢 OPEN_REDIRECT — `packages/wp-pay/core/src/Plugin.php:419` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $payment/$status)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/packages/wp-pay/core/src/Plugin.php
+++ b/packages/wp-pay/core/src/Plugin.php
@@ -419 +419 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect( $url );
```

### 🟣 BROKEN_ACCESS_CONTROL — `extensions/KnitPayPaymentButton/Gateway.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:knit_pay_payment_button_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_payment_button_submit() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `extensions/KnitPayPaymentButton/Gateway.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:knit_pay_payment_button_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_payment_button_submit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `gateways/CMI/Gateway.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/gateways/CMI/Gateway.php
+++ b/gateways/CMI/Gateway.php
@@ -139 +139 @@
+			// FIX: use an allowlist; validate_file($stream) and restrict to a known base dir
 			$stream      = fopen( 'php://input', 'rb' );
```

### ⚫ LFI — `gateways/Cashfree/Listener.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/Cashfree/Listener.php
+++ b/gateways/Cashfree/Listener.php
@@ -22 +22 @@
+		// FIX: use an allowlist; validate_file($post_body) and restrict to a known base dir
 		$post_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `gateways/Coinbase/Listener.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/gateways/Coinbase/Listener.php
+++ b/gateways/Coinbase/Listener.php
@@ -22 +22 @@
+		// FIX: use an allowlist; validate_file($stream) and restrict to a known base dir
 		$stream    = fopen( 'php://input', 'rb' );
```

### ⚫ LFI — `gateways/Fygaro/Listener.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/Fygaro/Listener.php
+++ b/gateways/Fygaro/Listener.php
@@ -20 +20 @@
+		// FIX: use an allowlist; validate_file($post_body) and restrict to a known base dir
 		$post_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `gateways/Nafezly/Compat/Http/Request.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/Nafezly/Compat/Http/Request.php
+++ b/gateways/Nafezly/Compat/Http/Request.php
@@ -117 +117 @@
+		// FIX: use an allowlist; validate_file($cachedContent) and restrict to a known base dir
 		self::$cachedContent = file_get_contents( 'php://input' );
```

### ⚫ LFI — `gateways/Nafezly/Gateway.php:231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/Nafezly/Gateway.php
+++ b/gateways/Nafezly/Gateway.php
@@ -231 +231 @@
+			// FIX: use an allowlist; validate_file($raw_content) and restrict to a known base dir
 			$raw_content = file_get_contents( 'php://input' );
```

### ⚫ LFI — `gateways/PayPal/Webhook.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/gateways/PayPal/Webhook.php
+++ b/gateways/PayPal/Webhook.php
@@ -114 +114 @@
+		// FIX: use an allowlist; validate_file($stream) and restrict to a known base dir
 		$stream    = fopen( 'php://input', 'rb' );
```

### ⚫ LFI — `gateways/PayU/Listener.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/gateways/PayU/Listener.php
+++ b/gateways/PayU/Listener.php
@@ -20 +20 @@
+		// FIX: use an allowlist; validate_file($stream) and restrict to a known base dir
 		$stream      = fopen( 'php://input', 'rb' );
```

### ⚫ LFI — `gateways/Razorpay/Listener.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/Razorpay/Listener.php
+++ b/gateways/Razorpay/Listener.php
@@ -25 +25 @@
+		// FIX: use an allowlist; validate_file($post_body) and restrict to a known base dir
 		$post_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `gateways/Stripe/Webhook.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/gateways/Stripe/Webhook.php
+++ b/gateways/Stripe/Webhook.php
@@ -107 +107 @@
+		// FIX: use an allowlist; validate_file($post_body) and restrict to a known base dir
 		$post_body = @file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          knit-pay
Version:         9.6.1.0
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 10
Root Cause:      $payment->add_note( 'EBS Response: <pre>' . print_r( $posted_data, true ) . '</p
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
