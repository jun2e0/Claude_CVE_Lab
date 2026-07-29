# Vulnerability Scan Report — `woo-variation-swatches` v2.3.0

- Generated: 2026-07-29 03:07:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a8a0d870c78643584d92a84fe321ff0b03717e0bcc07e64327fbef7f1b369d91`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/getwooplugins/class-getwooplugins-plugin-deactivate-feedback.php:161` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/getwooplugins/class-getwooplugins-plugin-deactivate-feedback.php
+++ b/includes/getwooplugins/class-getwooplugins-plugin-deactivate-feedback.php
@@ -161 +161 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( esc_url_raw( $api_url ), array(
```

---

```
======================================
Round Summary

Target:          woo-variation-swatches
Version:         2.3.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post( esc_url_raw( $api_url ), array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
