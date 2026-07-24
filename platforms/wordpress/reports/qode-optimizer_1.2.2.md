# Vulnerability Scan Report — `qode-optimizer` v1.2.2

- Generated: 2026-07-24 08:14:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2cabc9713f9e306149d6ade42234399e0390b6514bdf7d806aff3b48e9c6b543`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 LFI — `inc/admin/helpers/helper.php:105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $template)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/admin/helpers/helper.php
+++ b/inc/admin/helpers/helper.php
@@ -105 +105 @@
+// FIX: use an allowlist; validate_file($template) and restrict to a known base dir
 include( $template );
```

### 🟢 RCE — `inc/admin/helpers/helper.php:578` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/admin/helpers/helper.php
+++ b/inc/admin/helpers/helper.php
@@ -578 +578 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func( $callback, $value );
```

---

```
======================================
Round Summary

Target:          qode-optimizer
Version:         1.2.2
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      include( $template );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
