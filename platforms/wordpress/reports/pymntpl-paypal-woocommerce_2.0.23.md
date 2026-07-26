# Vulnerability Scan Report — `pymntpl-paypal-woocommerce` v2.0.23

- Generated: 2026-07-26 11:37:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `37ff7b0a2043600b466fe68642212fbd3f159dc1ed7e34f5d1555aa2988e83d2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Rest/Routes/WebhookRoute.php:62` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/src/Rest/Routes/WebhookRoute.php
+++ b/src/Rest/Routes/WebhookRoute.php
@@ -62 +62 @@
+				// FIX: esc_html( $payload )   /* or esc_attr / wp_kses_post depending on context */
 				sprintf( ' Payload: %s', print_r( $payload, true ) ),
```

## Cross-verified false positives

### ⚫ SSRF — `src/ReCaptcha/ReCaptchaController.php:100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/ReCaptcha/ReCaptchaController.php
+++ b/src/ReCaptcha/ReCaptchaController.php
@@ -100 +100 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', [
```

---

```
======================================
Round Summary

Target:          pymntpl-paypal-woocommerce
Version:         2.0.23
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      sprintf( ' Payload: %s', print_r( $payload, true ) ),
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
