# Vulnerability Scan Report — `customify` v2.10.8

- Generated: 2026-08-03 06:48:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `09ef1f40f56d58d7153c0dec28a496508b4c3297cb7964def4cc7497aa7ddc73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/admin-settings/core/classes/Processor.php:111` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings/core/classes/Processor.php
+++ b/includes/admin-settings/core/classes/Processor.php
@@ -111 +111 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($option_key, $new_option);
```

## Cross-verified false positives

### ⚫ RCE — `includes/admin-settings/core/classes/Processor.php:187` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings/core/classes/Processor.php
+++ b/includes/admin-settings/core/classes/Processor.php
@@ -187 +187 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $input[$key] ) + allowlist
 				$input[$key] = call_user_func($callback, $input[$key], $field, $this);
```

### ⚫ RCE — `includes/admin-settings/core/classes/Processor.php:298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings/core/classes/Processor.php
+++ b/includes/admin-settings/core/classes/Processor.php
@@ -298 +298 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 			call_user_func($callback, $input, $this);
```

### ⚫ RCE — `includes/admin-settings/core/classes/Processor.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings/core/classes/Processor.php
+++ b/includes/admin-settings/core/classes/Processor.php
@@ -328 +328 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 			call_user_func($callback, $input, $this);
```

---

```
======================================
Round Summary

Target:          customify
Version:         2.10.8
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      update_option($option_key, $new_option);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
