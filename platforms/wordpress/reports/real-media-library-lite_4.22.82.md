# Vulnerability Scan Report — `real-media-library-lite` v4.22.82

- Generated: 2026-07-24 13:34:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d66b5726d9a4fc8bca0420d850d5de7e1fd469de4e36fe7055f7507eb6a537cf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 RCE — `inc/folder/BaseFolder.php:140` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $map)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/folder/BaseFolder.php
+++ b/inc/folder/BaseFolder.php
@@ -140 +140 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $initial ) + allowlist
 $initial = \call_user_func_array($map, [$initial, $this]);
```

### 🟢 RCE — `inc/folder/BaseFolder.php:159` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $map)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/folder/BaseFolder.php
+++ b/inc/folder/BaseFolder.php
@@ -159 +159 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $name ) + allowlist
 $name = \call_user_func_array($map, [$name, $f]);
```

---

```
======================================
Round Summary

Target:          real-media-library-lite
Version:         4.22.82
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $initial = \call_user_func_array($map, [$initial, $this]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
