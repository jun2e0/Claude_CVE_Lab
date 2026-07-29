# Vulnerability Scan Report — `woo-stripe-payment` v4.0.8

- Generated: 2026-07-29 05:03:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `55b69d4fc2ed6d075f887d2ee3a56613ddafa06985ba9cc9c40bcdd8564f4e93`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `src/Rest/Routes/V1/Admin/GatewaySettings.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/src/Rest/Routes/V1/Admin/GatewaySettings.php
+++ b/src/Rest/Routes/V1/Admin/GatewaySettings.php
@@ -222 +222 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://api.stripe.com/v1/payment_methods', [
```

---

```
======================================
Round Summary

Target:          woo-stripe-payment
Version:         4.0.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
