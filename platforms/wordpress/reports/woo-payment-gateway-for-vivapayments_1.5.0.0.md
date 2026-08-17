# Vulnerability Scan Report — `woo-payment-gateway-for-vivapayments` v1.5.0.0

- Generated: 2026-08-17 08:53:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce0aadd287360c0a28c9400cd935a29ca92fb467bb30c8656f845692ff1b0017`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `classes/WC_Papaki_Vivapayments_Gateway.php:486` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/WC_Papaki_Vivapayments_Gateway.php
+++ b/classes/WC_Papaki_Vivapayments_Gateway.php
@@ -486 +486 @@
+// FIX: wp_http_validate_url( $session ) + host allowlist before the request
 $session = curl_init( $request );
```

### 🟡 SSRF — `classes/WC_Papaki_Vivapayments_Gateway.php:491` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/WC_Papaki_Vivapayments_Gateway.php
+++ b/classes/WC_Papaki_Vivapayments_Gateway.php
@@ -491 +491 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = curl_exec( $session );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/WC_Papaki_Vivapayments_Gateway.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_papaki_vivapayments_gateway`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler check_vivapayments_response() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-payment-gateway-for-vivapayments
Version:         1.5.0.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $session = curl_init( $request );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
