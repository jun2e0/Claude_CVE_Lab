# Vulnerability Scan Report — `wp-nmi-gateway-pci-woocommerce` v1.2.11

- Generated: 2026-07-28 01:32:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `25ea33112bfc0d5e2ac3ad0329c838c4ca9644faa2e795e72ea225a9cc55fb2d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ SSRF — `includes/class-wc-gateway-nmi.php:648` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-nmi.php
+++ b/includes/class-wc-gateway-nmi.php
@@ -648 +648 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_post( $request_url, array( 'body' => $args , 'headers' => $headers ) );
```

---

```
======================================
Round Summary

Target:          wp-nmi-gateway-pci-woocommerce
Version:         1.2.11
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
