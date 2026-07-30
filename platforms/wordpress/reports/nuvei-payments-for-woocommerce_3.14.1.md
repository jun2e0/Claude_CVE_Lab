# Vulnerability Scan Report — `nuvei-payments-for-woocommerce` v3.14.1

- Generated: 2026-07-30 00:36:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `355fd4cb38e89944359e2dc3f6b64814d955459a87a33831349d960d9d6823ab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `nuvei-payments-for-woocommerce.php:860` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/nuvei-payments-for-woocommerce.php
+++ b/nuvei-payments-for-woocommerce.php
@@ -860 +860 @@
+		// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" id="nuveiPayForExistingOrder" value="' . esc_attr( $order_id ) . '" />';
```

---

```
======================================
Round Summary

Target:          nuvei-payments-for-woocommerce
Version:         3.14.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
