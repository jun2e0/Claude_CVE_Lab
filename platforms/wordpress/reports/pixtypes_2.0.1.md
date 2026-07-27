# Vulnerability Scan Report — `pixtypes` v2.0.1

- Generated: 2026-07-27 00:21:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ec6d257cb89989f63acacb890f7740fe3d443e0d697bc6fe7a81b7a5914547c9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### ⚪ RCE — `core/classes/Processor.php:191` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/classes/Processor.php
+++ b/core/classes/Processor.php
@@ -191 +191 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $input[$key] ) + allowlist
 				$input[$key] = call_user_func($callback, $input[$key], $field, $this);
```

### ⚪ RCE — `core/classes/Processor.php:309` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/classes/Processor.php
+++ b/core/classes/Processor.php
@@ -309 +309 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 			call_user_func($callback, $input, $this);
```

### ⚪ RCE — `core/classes/Processor.php:339` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/classes/Processor.php
+++ b/core/classes/Processor.php
@@ -339 +339 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callback ) + allowlist
 			call_user_func($callback, $input, $this);
```

---

```
======================================
Round Summary

Target:          pixtypes
Version:         2.0.1
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $input[$key] = call_user_func($callback, $input[$key], $field, $this);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
