# Vulnerability Scan Report — `gls-shipping-for-woocommerce` v1.5.0

- Generated: 2026-07-28 05:03:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ef106cf8d4a6681f640ffd896dddb587924473e941aec3d98151888ee9e9db6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `gls-shipping-for-woocommerce.php:219` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/gls-shipping-for-woocommerce.php
+++ b/gls-shipping-for-woocommerce.php
@@ -219 +219 @@
+// FIX: esc_html( $file_contents )   /* or esc_attr / wp_kses_post depending on context */
 echo $file_contents; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Binary PDF data
```

---

```
======================================
Round Summary

Target:          gls-shipping-for-woocommerce
Version:         1.5.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo $file_contents; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEs
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
