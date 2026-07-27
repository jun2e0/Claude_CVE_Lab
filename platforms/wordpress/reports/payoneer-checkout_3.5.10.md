# Vulnerability Scan Report — `payoneer-checkout` v3.5.10

- Generated: 2026-07-27 10:20:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3226e279e7d9e6080266b34b3e07e6793c75e2b4997bec8f6ef38b87aa7e0a1d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `modules/inpsyde/payment-gateway/src/PaymentGateway.php:291` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/modules/inpsyde/payment-gateway/src/PaymentGateway.php
+++ b/modules/inpsyde/payment-gateway/src/PaymentGateway.php
@@ -291 +291 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $field['sanitize_callback'] ) + allowlist
 return call_user_func($field['sanitize_callback'], $value);
```

## Cross-verified false positives

### ⚫ LFI — `modules/inpsyde/payoneer-payment-gateway-checkout/inc/services.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/inpsyde/payoneer-payment-gateway-checkout/inc/services.php
+++ b/modules/inpsyde/payoneer-payment-gateway-checkout/inc/services.php
@@ -98 +98 @@
+        // FIX: use an allowlist; validate_file($rawData) and restrict to a known base dir
         $rawData = (string) file_get_contents("php://input");
```

---

```
======================================
Round Summary

Target:          payoneer-checkout
Version:         3.5.10
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      return call_user_func($field['sanitize_callback'], $value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
