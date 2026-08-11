# Vulnerability Scan Report — `wp-widget-in-navigation` v3.1

- Generated: 2026-08-11 22:37:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `40c5634d01343f304b097a4ddefc726740d50052b49eca06bfac03df7f0db8fc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `init/menu-yspl-win.php:146` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $callback)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/init/menu-yspl-win.php
+++ b/init/menu-yspl-win.php
@@ -146 +146 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 call_user_func_array( $callback, $params );
```

---

```
======================================
Round Summary

Target:          wp-widget-in-navigation
Version:         3.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      call_user_func_array( $callback, $params );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
