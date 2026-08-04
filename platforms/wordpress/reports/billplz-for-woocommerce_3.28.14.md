# Vulnerability Scan Report — `billplz-for-woocommerce` v3.28.14

- Generated: 2026-08-04 07:34:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9b0347a96bfa839546c030e231ca8708938449971cbc14e9053bcd90cd31ffa8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/wc_billplz_gateway.php:685` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/wc_billplz_gateway.php
+++ b/includes/wc_billplz_gateway.php
@@ -685 +685 @@
+        // FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
         self::log('Failed X Signature Validation. Information: '.print_r($_REQUEST, true));
```

---

```
======================================
Round Summary

Target:          billplz-for-woocommerce
Version:         3.28.14
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      self::log('Failed X Signature Validation. Information: '.print_r($_REQUEST, true
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
