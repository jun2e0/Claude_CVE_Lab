# Vulnerability Scan Report — `listo` v1.9.1

- Generated: 2026-09-02 01:55:24Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `20837e01ea332216344a94d7662ac1e4bd974c05446a249484e211079b8827a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `listo.php:112` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $type)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/listo.php
+++ b/listo.php
@@ -112 +112 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $items ) + allowlist
 $items = call_user_func( array( $class, 'items' ) );
```

---

```
======================================
Round Summary

Target:          listo
Version:         1.9.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $items = call_user_func( array( $class, 'items' ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
