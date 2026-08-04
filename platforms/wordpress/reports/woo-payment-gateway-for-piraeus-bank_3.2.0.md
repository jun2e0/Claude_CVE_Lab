# Vulnerability Scan Report — `woo-payment-gateway-for-piraeus-bank` v3.2.0

- Generated: 2026-08-04 04:51:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `62ff7acb39438553e3e3a82b23aaae808850205f5731a5537cb22d7778a443fd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/WC_Piraeusbank_Gateway.php:192` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/WC_Piraeusbank_Gateway.php
+++ b/classes/WC_Piraeusbank_Gateway.php
@@ -192 +192 @@
+// FIX: esc_html( $ip )   /* or esc_attr / wp_kses_post depending on context */
 echo '<li><strong>Server Ip:</strong> ' . $ip . '</li>';
```

---

```
======================================
Round Summary

Target:          woo-payment-gateway-for-piraeus-bank
Version:         3.2.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      echo '<li><strong>Server Ip:</strong> ' . $ip . '</li>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
