# Vulnerability Scan Report — `get-a-quote-button-for-woocommerce` v6.6.2

- Generated: 2026-07-24 05:41:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eb1688412cb40c080a69ce4df01ce10f370733a069ce3dcf40837f159c9d270a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/wpforms/class.smart-tags.php:387` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wpforms/class.smart-tags.php
+++ b/includes/wpforms/class.smart-tags.php
@@ -387 +387 @@
+			// FIX: esc_html( $block )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="_wpb_gqb_auto_product_data" value="' . esc_attr( base64_encode( $block ) ) . '">';
```

---

```
======================================
Round Summary

Target:          get-a-quote-button-for-woocommerce
Version:         6.6.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
