# Vulnerability Scan Report — `content-restriction` v1.4.1

- Generated: 2026-07-17 17:37:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82494b33c3cdbeda7836e73f0d6efb159f9aa24a35662f94fe368b2a1d6c8fb9`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ RCE — `app/Common/RouteBase.php:99` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Common/RouteBase.php
+++ b/app/Common/RouteBase.php
@@ -99 +99 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitizer ) + allowlist
 				return call_user_func_array( $sanitizer, [$_value] );
```

---

```
======================================
Round Summary

Target:          content-restriction
Version:         1.4.1
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      return call_user_func_array( $sanitizer, [$_value] );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
