# Vulnerability Scan Report — `paystack-for-give` v3.0.0

- Generated: 2026-09-07 13:24:59Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0c7c65cdc04d3414e451f442561e99ba10961483eb6e1c094ccc423fd4c6516a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `src/Paystack/Gateway/PaystackGateway.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Paystack/Gateway/PaystackGateway.php
+++ b/src/Paystack/Gateway/PaystackGateway.php
@@ -463 +463 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         $input = @file_get_contents("php://input");
```

---

```
======================================
Round Summary

Target:          paystack-for-give
Version:         3.0.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
