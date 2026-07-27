# Vulnerability Scan Report — `express-checkout-paypal-payment-gateway-for-woocommerce` v1.9.4

- Generated: 2026-07-27 11:09:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b0deac2a35b978498857c938fbd35c97c05795a80704d016df6bfb122be77fc9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/log.php:44` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $mg)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/log.php
+++ b/includes/log.php
@@ -44 +44 @@
+// FIX: esc_html( $log_text )   /* or esc_attr / wp_kses_post depending on context */
 $log_text = $head . print_r( $msg, true );
```

### 🟢 XSS — `includes/log.php:54` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $mg)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/log.php
+++ b/includes/log.php
@@ -54 +54 @@
+// FIX: esc_html( $log_text )   /* or esc_attr / wp_kses_post depending on context */
 $log_text = $head . print_r( $msg, true );
```

---

```
======================================
Round Summary

Target:          express-checkout-paypal-payment-gateway-for-woocommerce
Version:         1.9.4
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $log_text = $head . print_r( $msg, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
