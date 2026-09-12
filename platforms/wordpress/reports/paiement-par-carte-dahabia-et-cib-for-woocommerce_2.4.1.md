# Vulnerability Scan Report — `paiement-par-carte-dahabia-et-cib-for-woocommerce` v2.4.1

- Generated: 2026-09-12 09:14:25Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d43dc7431288df03e2a7c86469ee4e3aef8c1b329aded17b2cb3ac8725518b46`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 3 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-wc-satimipay-gateway.php:158` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-satimipay-gateway.php
+++ b/includes/class-wc-satimipay-gateway.php
@@ -158 +158 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( add_query_arg( $args, $this->api_confirmation_url ) );
```

### 🟡 SSRF — `includes/class-wc-satimipay-gateway.php:203` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-satimipay-gateway.php
+++ b/includes/class-wc-satimipay-gateway.php
@@ -203 +203 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, [
```

### 🟣 BROKEN_ACCESS_CONTROL — `paiement-par-carte-dahabia-et-cib-for-woocommerce.php:39` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:satimipay-send-order-pdf-to-email`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler send_order_pdf_to_email() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-satimipay-gateway.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:satimipay-return-url`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler order_confirm() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-satimipay-gateway.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:satimipay-fail-url`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler order_failed() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `paiement-par-carte-dahabia-et-cib-for-woocommerce.php:149` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in send_order_pdf_to_email (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          paiement-par-carte-dahabia-et-cib-for-woocommerce
Version:         2.4.1
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_get( add_query_arg( $args, $this->api_confirmation_url ) )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
