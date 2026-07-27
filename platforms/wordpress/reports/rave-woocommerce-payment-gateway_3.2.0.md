# Vulnerability Scan Report — `rave-woocommerce-payment-gateway` v3.2.0

- Generated: 2026-07-27 06:45:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7df9e23bfe42e4c312717b8d0570b04e3a7e2b0c54b213212d485f4da07aa025`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `includes/class-flw-wc-payment-gateway.php:694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-flw-wc-payment-gateway.php
+++ b/includes/class-flw-wc-payment-gateway.php
@@ -694 +694 @@
+		// FIX: use an allowlist; validate_file($event) and restrict to a known base dir
 		$event = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          rave-woocommerce-payment-gateway
Version:         3.2.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
