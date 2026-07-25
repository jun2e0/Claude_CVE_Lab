# Vulnerability Scan Report — `windpress` v3.2.86

- Generated: 2026-07-25 16:45:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2c5a9ffdd315e84a4612224aaef0f6d1c4e272d420d1e75d62cbe42e3dd5b5a0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `src/Core/Cache.php:85` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $callback/$metadata)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Core/Cache.php
+++ b/src/Core/Cache.php
@@ -85 +85 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = call_user_func($callback, $metadata);
```

---

```
======================================
Round Summary

Target:          windpress
Version:         3.2.86
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $result = call_user_func($callback, $metadata);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
