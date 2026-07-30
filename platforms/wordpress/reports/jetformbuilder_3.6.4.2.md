# Vulnerability Scan Report — `jetformbuilder` v3.6.4.2

- Generated: 2026-07-30 10:24:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `383a88e0d7b57df5ae1b2014abcef0bf5d6e75cfb6a5dc8c24a140f542ef0afe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/classes/tools.php:506` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $params)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/classes/tools.php
+++ b/includes/classes/tools.php
@@ -506 +506 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 call_user_func( $callback, ...$params );
```

---

```
======================================
Round Summary

Target:          jetformbuilder
Version:         3.6.4.2
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      call_user_func( $callback, ...$params );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
