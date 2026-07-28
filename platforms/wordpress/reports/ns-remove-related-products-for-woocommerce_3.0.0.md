# Vulnerability Scan Report — `ns-remove-related-products-for-woocommerce` v3.0.0

- Generated: 2026-07-28 01:31:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9900c75a3299eb5036958475cc3908e96932b727256b83b9c1f1bdea925730b1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ SSRF — `plugineye/plugineye-ajax/plugineye_on_deactivation_function.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugineye/plugineye-ajax/plugineye_on_deactivation_function.php
+++ b/plugineye/plugineye-ajax/plugineye_on_deactivation_function.php
@@ -45 +45 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request( 'http://api.plugineye.com/public/api/v1/updateStatus/'.$row_id, $args );
```

---

```
======================================
Round Summary

Target:          ns-remove-related-products-for-woocommerce
Version:         3.0.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
