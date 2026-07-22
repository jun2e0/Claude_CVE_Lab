# Vulnerability Scan Report — `product-video-gallery-slider-for-woocommerce` v1.5.1.9

- Generated: 2026-07-22 10:17:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d555feefc4711f9b970958f932814cf332ca70236680a1d662b02cf674580762`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `public/class-rendering.php:347` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/public/class-rendering.php
+++ b/public/class-rendering.php
@@ -347 +347 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'woocommerce_single_product_image_html', $html, $product_id );
```

---

```
======================================
Round Summary

Target:          product-video-gallery-slider-for-woocommerce
Version:         1.5.1.9
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo apply_filters( 'woocommerce_single_product_image_html', $html, $product_id 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
