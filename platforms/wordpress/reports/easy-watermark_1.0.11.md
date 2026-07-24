# Vulnerability Scan Report — `easy-watermark` v1.0.11

- Generated: 2026-07-24 08:15:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `564928b2a2d51fe29e2c604f58fda66ea5fb761bd9e7546b0a64c9724a89ab02`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `src/classes/AttachmentProcessor/AttachmentProcessorGD.php:712` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/classes/AttachmentProcessor/AttachmentProcessorGD.php
+++ b/src/classes/AttachmentProcessor/AttachmentProcessorGD.php
@@ -712 +712 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = call_user_func_array( $func_name, $params );
```

---

```
======================================
Round Summary

Target:          easy-watermark
Version:         1.0.11
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $result = call_user_func_array( $func_name, $params );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
