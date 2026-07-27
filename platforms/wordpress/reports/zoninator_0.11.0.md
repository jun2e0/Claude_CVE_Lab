# Vulnerability Scan Report — `zoninator` v0.11.0

- Generated: 2026-07-26 23:55:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c2d9099bd2c6f302a14ca90605c91d4f03f5063a16314a06e4f3730e365c7656`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ RCE — `src/class-zoninator-api-controller.php:415` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/class-zoninator-api-controller.php
+++ b/src/class-zoninator-api-controller.php
@@ -415 +415 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 			$value = ( is_array( $value ) ) ? array_map( $sanitize_callback, $value ) : call_user_func( $sanitize_callback, $value );
```

---

```
======================================
Round Summary

Target:          zoninator
Version:         0.11.0
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $value = ( is_array( $value ) ) ? array_map( $sanitize_callback, $value ) : call
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
