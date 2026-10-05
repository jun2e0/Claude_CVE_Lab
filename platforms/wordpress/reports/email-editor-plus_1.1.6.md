# Vulnerability Scan Report — `email-editor-plus` v1.1.6

- Generated: 2026-10-05 22:35:41Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `051b94ae41fe4d84bbce47f16e5a72d4d9e15f0bb904beb0fa9c88b854e48246`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `Core/Helpers/Input.php:98` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/Core/Helpers/Input.php
+++ b/Core/Helpers/Input.php
@@ -98 +98 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_callbacks[ $type ] ) + allowlist
 return self::filterXss( call_user_func( self::$sanitize_callbacks[ $type ], $value ) );
```

---

```
======================================
Round Summary

Target:          email-editor-plus
Version:         1.1.6
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      return self::filterXss( call_user_func( self::$sanitize_callbacks[ $type ], $val
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
