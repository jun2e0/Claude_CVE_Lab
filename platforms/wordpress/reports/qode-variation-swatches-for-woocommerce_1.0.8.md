# Vulnerability Scan Report — `qode-variation-swatches-for-woocommerce` v1.0.8

- Generated: 2026-07-17 11:39:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cd3382871795c0bed180be4ba477ed71be39cdb7d2ca89ffa551562dc7cfbcf2`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `inc/admin/inc/admin-notice/class-qode-variation-swatches-for-woocommerce-admin-notice.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/inc/admin-notice/class-qode-variation-swatches-for-woocommerce-admin-notice.php
+++ b/inc/admin/inc/admin-notice/class-qode-variation-swatches-for-woocommerce-admin-notice.php
@@ -86 +86 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

---

```
======================================
Round Summary

Target:          qode-variation-swatches-for-woocommerce
Version:         1.0.8
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
