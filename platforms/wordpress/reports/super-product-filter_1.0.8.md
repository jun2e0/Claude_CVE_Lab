# Vulnerability Scan Report — `super-product-filter` v1.0.8

- Generated: 2026-08-25 00:25:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6b09084a7e28ca3f27e1b7025bf803fceb94193bb7cd6e3c1c5e3d60146dc9ba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ RCE — `admin/inc/helper-functions.php:45` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/inc/helper-functions.php
+++ b/admin/inc/helper-functions.php
@@ -45 +45 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
             $value = call_user_func($sanitize, htmlspecialchars_decode($value));
```

---

```
======================================
Round Summary

Target:          super-product-filter
Version:         1.0.8
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $value = call_user_func($sanitize, htmlspecialchars_decode($value));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
