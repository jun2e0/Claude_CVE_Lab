# Vulnerability Scan Report — `woo-payu-payment-gateway` v2.10.1

- Generated: 2026-07-23 09:13:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a87d5a81610dbca6ddfc64797a4b65e12e0f229a330bb465305f61d1c2d4267`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `Payu/Gateways/WC_Payu_Gateways.php:1110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/Payu/Gateways/WC_Payu_Gateways.php
+++ b/Payu/Gateways/WC_Payu_Gateways.php
@@ -1110 +1110 @@
+			// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 			$body = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          woo-payu-payment-gateway
Version:         2.10.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
