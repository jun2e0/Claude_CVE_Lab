# Vulnerability Scan Report — `block-control` v2.0.1

- Generated: 2026-08-30 03:48:22Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a5750be9bf2f7cb02cab619fffaca5e52443b8fc21ca0a80dda83b528c6d2f8d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `inc/class-viewport.php:267` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $viewports)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/class-viewport.php
+++ b/inc/class-viewport.php
@@ -267 +267 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 \update_option( self::OPTION_NAME, $viewports );
```

---

```
======================================
Round Summary

Target:          block-control
Version:         2.0.1
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      \update_option( self::OPTION_NAME, $viewports );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
