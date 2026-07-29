# Vulnerability Scan Report — `crypto-payment-gateway` v1.1.6

- Generated: 2026-07-29 03:57:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ecbec4943e207f6ca4bee5cbe186e2eb6f47d37e0f3a9f90579e63e59edf2c41`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 6 |

## Cross-verified false positives

### ⚫ SSRF — `includes/class-paygatedotto-crypto-payment-gateway-dynamic.php:514` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
+++ b/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
@@ -514 +514 @@
+// FIX: wp_http_validate_url( $paygatedottocryptogateway_dynamic_response ) + host allowlist before the request
 $paygatedottocryptogateway_dynamic_response = wp_remote_get('https://api.paygate.to/crypto/' . $paygatedottocryptogateway_dynamic_path . '/convert.php?value=' . $paygatedottocryptogateway_dynamic_total . '&from=' . strtolower($paygatedottocryptogateway_dynamic_currency), array('timeout' => 30));
```

### ⚫ SSRF — `includes/class-paygatedotto-crypto-payment-gateway-dynamic.php:534` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
+++ b/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
@@ -534 +534 @@
+// FIX: wp_http_validate_url( $paygatedottocryptogateway_dynamic_feesest_response ) + host allowlist before the request
 $paygatedottocryptogateway_dynamic_feesest_response = wp_remote_get('https://api.paygate.to/crypto/' . $paygatedottocryptogateway_dynamic_path . '/fees.php', array('timeout' => 30));
```

### ⚫ SSRF — `includes/class-paygatedotto-crypto-payment-gateway-dynamic.php:552` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
+++ b/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
@@ -552 +552 @@
+// FIX: wp_http_validate_url( $paygatedottocryptogateway_dynamic_revfeesest_response ) + host allowlist before the request
 $paygatedottocryptogateway_dynamic_revfeesest_response = wp_remote_get('https://api.paygate.to/crypto/' . $paygatedottocryptogateway_dynamic_path . '/convert.php?value=' . $paygatedottocryptogateway_dynamic_feesest_reference_total . '&from=usd', array('timeout' => 30));
```

### ⚫ SSRF — `includes/class-paygatedotto-crypto-payment-gateway-dynamic.php:574` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
+++ b/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
@@ -574 +574 @@
+// FIX: wp_http_validate_url( $paygatedottocryptogateway_dynamic_response_minimum ) + host allowlist before the request
 $paygatedottocryptogateway_dynamic_response_minimum = wp_remote_get('https://api.paygate.to/crypto/' . $paygatedottocryptogateway_dynamic_path . '/info.php', array('timeout' => 30));
```

### ⚫ SSRF — `includes/class-paygatedotto-crypto-payment-gateway-dynamic.php:593` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
+++ b/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
@@ -593 +593 @@
+// FIX: wp_http_validate_url( $paygatedottocryptogateway_dynamic_gen_wallet ) + host allowlist before the request
 $paygatedottocryptogateway_dynamic_gen_wallet = wp_remote_get('https://api.paygate.to/crypto/' . $paygatedottocryptogateway_dynamic_path . '/wallet.php?address=' . rawurlencode($paygatedottocryptogateway_dynamic_wallet) . '&callback=' . urlencode($paygatedottocryptogateway_dynamic_callback), array('timeout' => 30));
```

### ⚫ SSRF — `includes/class-paygatedotto-crypto-payment-gateway-dynamic.php:609` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
+++ b/includes/class-paygatedotto-crypto-payment-gateway-dynamic.php
@@ -609 +609 @@
+// FIX: wp_http_validate_url( $paygatedottocryptogateway_dynamic_genqrcode_response ) + host allowlist before the request
 $paygatedottocryptogateway_dynamic_genqrcode_response = wp_remote_get('https://api.paygate.to/crypto/' . $paygatedottocryptogateway_dynamic_path . '/qrcode.php?address=' . $paygatedottocryptogateway_dynamic_gen_addressIn, array('timeout' => 30));
```

---

```
======================================
Round Summary

Target:          crypto-payment-gateway
Version:         1.1.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 6
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
