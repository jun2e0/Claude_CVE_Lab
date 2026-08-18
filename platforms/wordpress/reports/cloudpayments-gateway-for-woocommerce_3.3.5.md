# Vulnerability Scan Report — `cloudpayments-gateway-for-woocommerce` v3.3.5

- Generated: 2026-08-18 00:45:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7a4cf1028cec021b7f0822d1ab996c393b1bb7b5058e7cc5535449b3607b354d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ LFI — `inc/class-cloud-payments-api.php:349` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/class-cloud-payments-api.php
+++ b/inc/class-cloud-payments-api.php
@@ -349 +349 @@
+            // FIX: use an allowlist; validate_file($message) and restrict to a known base dir
             $message = file_get_contents('php://input');
```

### ⚫ SSRF — `inc/wc-cloud-payments-gateway.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/wc-cloud-payments-gateway.php
+++ b/inc/wc-cloud-payments-gateway.php
@@ -245 +245 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(CP_CLOUDPAYMENTS_API_URL . 'payments/tokens/' . $widget_f,
```

---

```
======================================
Round Summary

Target:          cloudpayments-gateway-for-woocommerce
Version:         3.3.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
