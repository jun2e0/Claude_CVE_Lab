# Vulnerability Scan Report — `easy-elementor-addons` v2.3.7

- Generated: 2026-08-19 01:49:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c85fcea16662d0c04d03e6920d6fc647c044d2a890ccb0c38ed870ff0b069f91`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ RCE — `inc/helper-functions.php:1003` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/helper-functions.php
+++ b/inc/helper-functions.php
@@ -1003 +1003 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
                 $value = call_user_func($sanitize, ($value ? htmlspecialchars_decode($value) : ''));
```

---

```
======================================
Round Summary

Target:          easy-elementor-addons
Version:         2.3.7
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $value = call_user_func($sanitize, ($value ? htmlspecialchars_decode($value) : '
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
