# Vulnerability Scan Report — `advanced-product-fields-for-woocommerce` v1.7.1

- Generated: 2026-07-24 08:53:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c51ad76eb88f0095704bcf6b0a7a9b12d3d18263028121d276bff96ea70f9171`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/controllers/class-admin-controller.php:299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/controllers/class-admin-controller.php
+++ b/includes/controllers/class-admin-controller.php
@@ -299 +299 @@
+            // FIX: esc_html( $_POST['q'] )   /* or esc_attr / wp_kses_post depending on context */
             echo json_encode(Woocommerce_Service::find_products_by_name( $_POST['q'] ?? '' ) );
```

---

```
======================================
Round Summary

Target:          advanced-product-fields-for-woocommerce
Version:         1.7.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
