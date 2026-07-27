# Vulnerability Scan Report — `element-camp` v2.3.8

- Generated: 2026-07-27 00:19:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e7508cba7cc7f5d38357ef08ab6e8be61b046ccfd3881635a2efb32fa5ffc3c5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `elementor/elements/widgets/search/search.php:1852` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/elementor/elements/widgets/search/search.php
+++ b/elementor/elements/widgets/search/search.php
@@ -1852 +1852 @@
+                                // FIX: esc_html( $category )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="<?php echo esc_attr($category->slug); ?>" <?php selected(isset($_GET['product_cat']) ? sanitize_text_field(wp_unslash($_GET['product_cat'])) : '', $category->slug); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>>
```

---

```
======================================
Round Summary

Target:          element-camp
Version:         2.3.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
