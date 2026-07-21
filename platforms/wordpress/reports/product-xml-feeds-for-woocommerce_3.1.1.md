# Vulnerability Scan Report — `product-xml-feeds-for-woocommerce` v3.1.1

- Generated: 2026-07-20 14:41:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a2698da332d3bf2928c3da22408052d2f53b0a090b3511e7d461322043fbb204`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/shortcodes/class-alg-shortcodes.php:210` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $custom_function)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/class-alg-shortcodes.php
+++ b/includes/shortcodes/class-alg-shortcodes.php
@@ -210 +210 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = call_user_func( $custom_function, $result );
```

---

```
======================================
Round Summary

Target:          product-xml-feeds-for-woocommerce
Version:         3.1.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $result = call_user_func( $custom_function, $result );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
