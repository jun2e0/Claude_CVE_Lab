# Vulnerability Scan Report — `invisible-recaptcha` v1.3.1

- Generated: 2026-08-03 02:18:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c912ab6db182164f33d3dfbcb91a2582427c7237da3e6aa96a970d51fd29de8b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `engine/RequestHandler.php:45` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/engine/RequestHandler.php
+++ b/engine/RequestHandler.php
@@ -45 +45 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_retrieve_body(wp_remote_get( add_query_arg( array(
```

---

```
======================================
Round Summary

Target:          invisible-recaptcha
Version:         1.3.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_retrieve_body(wp_remote_get( add_query_arg( array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
