# Vulnerability Scan Report — `customify` v2.10.8

- Generated: 2026-07-24 01:56:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `09ef1f40f56d58d7153c0dec28a496508b4c3297cb7964def4cc7497aa7ddc73`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### ⚪ RCE — `includes/admin-settings/core/classes/Processor.php:187` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings/core/classes/Processor.php
+++ b/includes/admin-settings/core/classes/Processor.php
@@ -187 +187 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $input[$key] ) + allowlist
 				$input[$key] = call_user_func($callback, $input[$key], $field, $this);
```

### ⚪ RCE — `includes/admin-settings/core/classes/Processor.php:298` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings/core/classes/Processor.php
+++ b/includes/admin-settings/core/classes/Processor.php
@@ -298 +298 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 			call_user_func($callback, $input, $this);
```

### ⚪ RCE — `includes/admin-settings/core/classes/Processor.php:328` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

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
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $input[$key] = call_user_func($callback, $input[$key], $field, $this);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
