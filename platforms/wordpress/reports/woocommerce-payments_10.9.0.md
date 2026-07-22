# Vulnerability Scan Report — `woocommerce-payments` v10.9.0

- Generated: 2026-07-22 12:42:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d1c9aecee01c6023d37de4de0c6b05156cf983ab55549d6b651495c1e73fc53e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/class-wc-rest-payments-documents-controller.php:123` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wc-rest-payments-documents-controller.php
+++ b/includes/admin/class-wc-rest-payments-documents-controller.php
@@ -123 +123 @@
+// FIX: esc_html( $response['body'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $response['body'];
```

### 🟢 HEADER_INJECTION — `includes/admin/class-wc-rest-payments-documents-controller.php:117` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wc-rest-payments-documents-controller.php
+++ b/includes/admin/class-wc-rest-payments-documents-controller.php
@@ -117 +117 @@
+// FIX: strip CR/LF and sanitize before header( $response['headers'] )
 header( 'Content-Type: ' . $response['headers']['content-type'] );
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-wc-payment-gateway-wcpay.php:1129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-payment-gateway-wcpay.php
+++ b/includes/class-wc-payment-gateway-wcpay.php
@@ -1129 +1129 @@
+				// FIX: esc_html( $_GET['method'] )   /* or esc_attr / wp_kses_post depending on context */
 				data-method-id="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['method'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>"
```

### ⚫ XSS — `includes/multi-currency/AdminNotices.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/multi-currency/AdminNotices.php
+++ b/includes/multi-currency/AdminNotices.php
@@ -44 +44 @@
+			// FIX: esc_html( $notice['class'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="' . esc_attr( $notice['class'] ) . '" style="position:relative;">';
```

---

```
======================================
Round Summary

Target:          woocommerce-payments
Version:         10.9.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo $response['body'];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
