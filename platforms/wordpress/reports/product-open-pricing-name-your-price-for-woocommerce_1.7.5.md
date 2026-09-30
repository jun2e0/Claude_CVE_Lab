# Vulnerability Scan Report — `product-open-pricing-name-your-price-for-woocommerce` v1.7.5

- Generated: 2026-09-30 05:03:06Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `35ecc3d6a8b99aabaf1a68d4f4b0e7b3d580af981badd5e9b4c07c3609b7972a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-alg-wc-product-open-pricing-core.php:752` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-alg-wc-product-open-pricing-core.php
+++ b/includes/class-alg-wc-product-open-pricing-core.php
@@ -752 +752 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo str_replace(
```

---

```
======================================
Round Summary

Target:          product-open-pricing-name-your-price-for-woocommerce
Version:         1.7.5
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo str_replace(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
