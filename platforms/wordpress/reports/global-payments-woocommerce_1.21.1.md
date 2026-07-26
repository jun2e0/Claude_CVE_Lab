# Vulnerability Scan Report — `global-payments-woocommerce` v1.21.1

- Generated: 2026-07-26 04:30:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa3fcd73b49e7d91dd853a90ae8f2cedc5eb21c0cbc3917a27adfc9e3233b5cc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/PaymentMethods/AbstractAsyncPaymentMethod.php:309` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/PaymentMethods/AbstractAsyncPaymentMethod.php
+++ b/src/PaymentMethods/AbstractAsyncPaymentMethod.php
@@ -309 +309 @@
+				// FIX: esc_html( $request )   /* or esc_attr / wp_kses_post depending on context */
 				print_r( $request->get_body(), true )
```

## Cross-verified false positives

### ⚫ LFI — `src/Gateways/DiUiApms/AbstractApm.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Gateways/DiUiApms/AbstractApm.php
+++ b/src/Gateways/DiUiApms/AbstractApm.php
@@ -40 +40 @@
+		// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 		$raw_input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `src/Gateways/DiUiApms/AbstractApm.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Gateways/DiUiApms/AbstractApm.php
+++ b/src/Gateways/DiUiApms/AbstractApm.php
@@ -236 +236 @@
+			// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 			$raw_input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `src/Gateways/HppApms/AbstractHppApm.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Gateways/HppApms/AbstractHppApm.php
+++ b/src/Gateways/HppApms/AbstractHppApm.php
@@ -56 +56 @@
+        // FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
         $raw_input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `src/Gateways/Requests/AbstractRequest.php:154` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Gateways/Requests/AbstractRequest.php
+++ b/src/Gateways/Requests/AbstractRequest.php
@@ -154 +154 @@
+				// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 				return json_decode( file_get_contents( 'php://input' ) );
```

### ⚫ LFI — `src/Gateways/Traits/HppTrait.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Gateways/Traits/HppTrait.php
+++ b/src/Gateways/Traits/HppTrait.php
@@ -236 +236 @@
+		// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 		$raw_input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `src/Gateways/Traits/HppTrait.php:271` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Gateways/Traits/HppTrait.php
+++ b/src/Gateways/Traits/HppTrait.php
@@ -271 +271 @@
+		// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 		$raw_input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `src/PaymentMethods/DigitalWallets/ApplePay.php:227` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/PaymentMethods/DigitalWallets/ApplePay.php
+++ b/src/PaymentMethods/DigitalWallets/ApplePay.php
@@ -227 +227 @@
+		// FIX: use an allowlist; validate_file($responseValidationUrl) and restrict to a known base dir
 		$responseValidationUrl = json_decode( file_get_contents( 'php://input' ) );
```

### ⚫ XSS — `src/Gateways/Traits/HppTrait.php:569` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Gateways/Traits/HppTrait.php
+++ b/src/Gateways/Traits/HppTrait.php
@@ -569 +569 @@
+				// FIX: esc_html( $signature )   /* or esc_attr / wp_kses_post depending on context */
 				signatureInput.value = <?php echo wp_json_encode( $signature ); ?>;
```

---

```
======================================
Round Summary

Target:          global-payments-woocommerce
Version:         1.21.1
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 8
Root Cause:      print_r( $request->get_body(), true )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
