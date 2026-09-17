# Vulnerability Scan Report — `paychangu-gateway-for-woocommerce` v1.2.0

- Generated: 2026-09-17 12:36:38Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `625af8eb73431b5bd88d2c074cc4537e5f979250424954afa540a2c278c5d1a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 3 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-wc-paychangu-gateway.php:318` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-paychangu-gateway.php
+++ b/includes/class-wc-paychangu-gateway.php
@@ -318 +318 @@
+// FIX: wp_http_validate_url( $paychangu_request ) + host allowlist before the request
 $paychangu_request = wp_remote_get(
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-paychangu-gateway.php:93` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:paychangu_gateway`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api entry 'paychangu_gateway' -> verify_paychangu_transaction() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-paychangu-gateway.php:95` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:paychangu_success`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler process_success() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-paychangu-gateway.php:97` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:paychangu_webhook`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler handle_webhook() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-paychangu-gateway.php:509` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-paychangu-gateway.php
+++ b/includes/class-wc-paychangu-gateway.php
@@ -509 +509 @@
+        // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
         $payload = file_get_contents( 'php://input' );
```

### ⚫ SSRF — `includes/class-wc-paychangu-gateway.php:432` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-paychangu-gateway.php
+++ b/includes/class-wc-paychangu-gateway.php
@@ -432 +432 @@
+// FIX: wp_http_validate_url( $apiResponse ) + host allowlist before the request
 $apiResponse = wp_remote_post($apiUrl,
```

---

```
======================================
Round Summary

Target:          paychangu-gateway-for-woocommerce
Version:         1.2.0
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 2
Root Cause:      $paychangu_request = wp_remote_get(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
