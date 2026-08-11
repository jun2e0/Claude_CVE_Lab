# Vulnerability Scan Report — `payerurl-crypto-currency-payment-gateway-for-woocommerce` v1.8.7

- Generated: 2026-08-11 01:00:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `25ec607679c7c54f592e26260fceb9d4bab343765c1286d303d307e056a491e7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `class-payerurl-gateway.php:499` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-payerurl-gateway.php
+++ b/class-payerurl-gateway.php
@@ -499 +499 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($this->apiVerifyURL, $args);
```

### 🟣 BROKEN_ACCESS_CONTROL — `class-payerurl-gateway.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_payerurl`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler payerurl_response() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          payerurl-crypto-currency-payment-gateway-for-woocommerce
Version:         1.8.7
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post($this->apiVerifyURL, $args);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
