# Vulnerability Scan Report — `simpaisa-wallet-payment-services` v2.1.6

- Generated: 2026-08-10 01:32:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82c4451e774161652ac0eaf43059518ef8d0840279aaf0bb8b722718a581a4c5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `simpaisa-wallet-payment-services.php:228` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/simpaisa-wallet-payment-services.php
+++ b/simpaisa-wallet-payment-services.php
@@ -228 +228 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($paymentUrl, $payload);
```

### 🟡 SSRF — `simpaisa-wallet-payment-services.php:484` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/simpaisa-wallet-payment-services.php
+++ b/simpaisa-wallet-payment-services.php
@@ -484 +484 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($paymentUrl, $payload);
```

## Cross-verified false positives

### ⚫ LFI — `simpaisa-wallet-payment-services.php:316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/simpaisa-wallet-payment-services.php
+++ b/simpaisa-wallet-payment-services.php
@@ -316 +316 @@
+                // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
                 $json = $this->sanitize_input(file_get_contents("php://input"));
```

---

```
======================================
Round Summary

Target:          simpaisa-wallet-payment-services
Version:         2.1.6
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $response = wp_remote_post($paymentUrl, $payload);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
