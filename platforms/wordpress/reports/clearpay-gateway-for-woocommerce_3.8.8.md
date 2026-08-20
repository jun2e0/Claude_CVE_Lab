# Vulnerability Scan Report — `clearpay-gateway-for-woocommerce` v3.8.8

- Generated: 2026-08-20 07:33:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `14e4e22a226dd05b35abaa6ca5ccb3648b36569b614465ed6ed0619883b0b41a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `class/class-wc-gateway-clearpay.php:224` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/class/class-wc-gateway-clearpay.php
+++ b/class/class-wc-gateway-clearpay.php
@@ -224 +224 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 $message = print_r( $message, true );
```

---

```
======================================
Round Summary

Target:          clearpay-gateway-for-woocommerce
Version:         3.8.8
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $message = print_r( $message, true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
