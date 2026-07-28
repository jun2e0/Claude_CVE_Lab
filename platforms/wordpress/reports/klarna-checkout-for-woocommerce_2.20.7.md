# Vulnerability Scan Report — `klarna-checkout-for-woocommerce` v2.20.7

- Generated: 2026-07-28 08:17:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f5fc40da39288a423554078de9741beed2378d7eeee6e83b63d7be2022ff73f4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `blocks/src/OrderValidation.php:358` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $klarna_order/$order)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/blocks/src/OrderValidation.php
+++ b/blocks/src/OrderValidation.php
@@ -358 +358 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $request_url, $request_args );
```

---

```
======================================
Round Summary

Target:          klarna-checkout-for-woocommerce
Version:         2.20.7
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post( $request_url, $request_args );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
