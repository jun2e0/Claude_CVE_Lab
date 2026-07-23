# Vulnerability Scan Report — `megamenu` v3.10.6

- Generated: 2026-07-23 02:25:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6a9089366f00b52d6677cb1728e36871ee1fe0ebe45de91303d87f7b990a2a68`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ OPEN_REDIRECT — `classes/pages/general.php:99` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/pages/general.php
+++ b/classes/pages/general.php
@@ -99 +99 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 			wp_redirect( $url );
```

---

```
======================================
Round Summary

Target:          megamenu
Version:         3.10.6
Finding:         open_redirect via wp_redirect
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect( $url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
