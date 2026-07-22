# Vulnerability Scan Report — `copy-the-code` v5.5.2

- Generated: 2026-07-22 09:02:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b3d5eeb259d0442b1e4f11fb0a3cd9dfcd99657c744556e8a039288fa2cfbef1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ RCE — `includes/global-injector/class-rest.php:779` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/global-injector/class-rest.php
+++ b/includes/global-injector/class-rest.php
@@ -779 +779 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 				$value = call_user_func( $sanitize_callback, $data[ $key ] );
```

---

```
======================================
Round Summary

Target:          copy-the-code
Version:         5.5.2
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $value = call_user_func( $sanitize_callback, $data[ $key ] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
