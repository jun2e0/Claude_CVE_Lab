# Vulnerability Scan Report — `toyyibpay-for-woocommerce` v2.0.1

- Generated: 2026-08-11 05:50:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a0209078011d8cbe0d5ae6ecd67130f47d9cc51fcb8dbd4f6dd311487326de4f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/wc_toyyibpay_gateway.php:112` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:callback`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler check_toyyibpay_callback() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `src/wc_toyyibpay_gateway.php:553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/wc_toyyibpay_gateway.php
+++ b/src/wc_toyyibpay_gateway.php
@@ -553 +553 @@
+// FIX: wp_http_validate_url( $requestCheck ) + host allowlist before the request
 $requestCheck = wp_remote_post($urlCheck, $post_check);
```

---

```
======================================
Round Summary

Target:          toyyibpay-for-woocommerce
Version:         2.0.1
Finding:         broken_access_control via unauth-wc-api:callback
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      callback -> check_toyyibpay_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
