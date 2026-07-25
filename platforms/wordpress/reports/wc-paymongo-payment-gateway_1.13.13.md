# Vulnerability Scan Report — `wc-paymongo-payment-gateway` v1.13.13

- Generated: 2026-07-25 09:52:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e9ab069f0c9fe7c05901235b140f1e76bdf57e2c648904d5a838e0380945c18`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `classes/Cynder_PayMongo_Webhook_Handler.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/Cynder_PayMongo_Webhook_Handler.php
+++ b/classes/Cynder_PayMongo_Webhook_Handler.php
@@ -130 +130 @@
+        // FIX: use an allowlist; validate_file($requestBody) and restrict to a known base dir
         $requestBody = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          wc-paymongo-payment-gateway
Version:         1.13.13
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
