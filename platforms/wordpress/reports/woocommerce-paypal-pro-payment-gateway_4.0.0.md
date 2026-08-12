# Vulnerability Scan Report — `woocommerce-paypal-pro-payment-gateway` v4.0.0

- Generated: 2026-08-12 08:37:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6785e4cf4d5443c18eeffa44b51d4708725c95d95874c8b743c10195ec3cc04a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `woo-paypal-pro-gateway-paypal-checkout.php:439` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/woo-paypal-pro-gateway-paypal-checkout.php
+++ b/woo-paypal-pro-gateway-paypal-checkout.php
@@ -439 +439 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['sanitize_callback'] ) + allowlist
 return call_user_func( $field['sanitize_callback'], $value );
```

## Cross-verified false positives

### ⚫ LFI — `lib/paypal/class-tthq-paypal-webhook-event-handler.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/paypal/class-tthq-paypal-webhook-event-handler.php
+++ b/lib/paypal/class-tthq-paypal-webhook-event-handler.php
@@ -22 +22 @@
+		// FIX: use an allowlist; validate_file($event) and restrict to a known base dir
 		$event = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          woocommerce-paypal-pro-payment-gateway
Version:         4.0.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      return call_user_func( $field['sanitize_callback'], $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
