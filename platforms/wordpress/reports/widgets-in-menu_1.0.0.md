# Vulnerability Scan Report — `widgets-in-menu` v1.0.0

- Generated: 2026-08-06 00:27:28Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `4eb3a6cccf34fd358130a27f730a42978ce656c2c839da33de970283c1e45ea5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `classes/class-yawp-wim-walker.php:156` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $callback)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/class-yawp-wim-walker.php
+++ b/classes/class-yawp-wim-walker.php
@@ -156 +156 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 call_user_func_array( $callback, $params );
```

---

```
======================================
Round Summary

Target:          widgets-in-menu
Version:         1.0.0
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      call_user_func_array( $callback, $params );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
