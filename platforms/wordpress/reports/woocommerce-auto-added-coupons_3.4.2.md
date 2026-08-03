# Vulnerability Scan Report — `woocommerce-auto-added-coupons` v3.4.2

- Generated: 2026-08-03 02:38:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c032ba4afe5a55c535dc5c751b7ed83159938e7dd9caeb9d6aabca6109409dec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/plugins/WJECF_Admin.php:442` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/plugins/WJECF_Admin.php
+++ b/includes/plugins/WJECF_Admin.php
@@ -442 +442 @@
+                    // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                     $value = call_user_func($rule['callback'], $args);
```

---

```
======================================
Round Summary

Target:          woocommerce-auto-added-coupons
Version:         3.4.2
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $value = call_user_func($rule['callback'], $args);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
