# Vulnerability Scan Report — `payment-integration-wompi` v4.0.1

- Generated: 2026-08-10 00:35:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `abb5cffd19b83994f3650438f608fbcc2005bedd91633b904bcd81ef86ac618f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `includes/class-gateway-wompi-wwp.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-gateway-wompi-wwp.php
+++ b/includes/class-gateway-wompi-wwp.php
@@ -112 +112 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          payment-integration-wompi
Version:         4.0.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
