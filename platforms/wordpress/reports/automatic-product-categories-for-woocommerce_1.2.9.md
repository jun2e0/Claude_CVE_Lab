# Vulnerability Scan Report — `automatic-product-categories-for-woocommerce` v1.2.9

- Generated: 2026-08-25 00:25:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2ec65a8edde933dd1a23f3a53d06e7560fb7bb737659763ff7d858ed6381ec51`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `automatic-product-categories.php:577` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/automatic-product-categories.php
+++ b/automatic-product-categories.php
@@ -577 +577 @@
+							// FIX: esc_html( $_GET['paged'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo((int) (($_GET['paged'] ?? 1) - 1) * $per_page);
```

---

```
======================================
Round Summary

Target:          automatic-product-categories-for-woocommerce
Version:         1.2.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
