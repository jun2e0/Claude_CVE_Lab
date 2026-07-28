# Vulnerability Scan Report — `zakeke-interactive-product-designer` v4.3.9

- Generated: 2026-07-28 23:36:10Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `791d5396119738cda3304baa05be44cec22afb8792ece8fbee45137f57c76635`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ SSRF — `includes/class-zakeke-ajax.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-zakeke-ajax.php
+++ b/includes/class-zakeke-ajax.php
@@ -356 +356 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( ZAKEKE_ADMIN_URL . '/SharedPreview' . $path );
```

---

```
======================================
Round Summary

Target:          zakeke-interactive-product-designer
Version:         4.3.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
