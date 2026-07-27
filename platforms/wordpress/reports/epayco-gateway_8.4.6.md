# Vulnerability Scan Report — `epayco-gateway` v8.4.6

- Generated: 2026-07-27 06:47:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f75176cab7805e5701f68bb666570d26f99c2eb49b439bf7f514207fc8b43cbf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `classes/class-wc-gateway-epayco.php:1201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-epayco.php
+++ b/classes/class-wc-gateway-epayco.php
@@ -1201 +1201 @@
+// FIX: strip CR/LF and sanitize before header( $publicKey )
 setcookie($publicKey, $cookie_value, time() + (60 * 14), "/");
```

## Cross-verified false positives

### ⚫ SSRF — `classes/class-wc-gateway-epayco.php:821` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-epayco.php
+++ b/classes/class-wc-gateway-epayco.php
@@ -821 +821 @@
+                // FIX: wp_http_validate_url( $responseNewData ) + host allowlist before the request
                 $responseNewData = wp_remote_get('https://ms-checkout-response-transaction.epayco.co/checkout/history?historyId='.$_GET['ref_payco']);
```

### ⚫ SSRF — `classes/class-wc-gateway-epayco.php:830` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/class-wc-gateway-epayco.php
+++ b/classes/class-wc-gateway-epayco.php
@@ -830 +830 @@
+// FIX: wp_http_validate_url( $responseDataDetail ) + host allowlist before the request
 $responseDataDetail = wp_remote_get('https://cms.epayco.co/transaction/'. $jsonNewData['ePaycoID']);
```

---

```
======================================
Round Summary

Target:          epayco-gateway
Version:         8.4.6
Finding:         header_injection via setcookie
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      setcookie($publicKey, $cookie_value, time() + (60 * 14), "/");
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
