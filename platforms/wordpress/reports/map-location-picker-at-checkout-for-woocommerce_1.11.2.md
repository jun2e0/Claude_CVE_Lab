# Vulnerability Scan Report — `map-location-picker-at-checkout-for-woocommerce` v1.11.2

- Generated: 2026-07-29 00:01:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f83ec2b3dca4566131776ac38b67c2f0271eb5e24ef1da510e57fda251f72f3a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/Notices/Notice.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Notices/Notice.php
+++ b/includes/Notices/Notice.php
@@ -150 +150 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect( $_SERVER['HTTP_REFERER'] );
```

---

```
======================================
Round Summary

Target:          map-location-picker-at-checkout-for-woocommerce
Version:         1.11.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
