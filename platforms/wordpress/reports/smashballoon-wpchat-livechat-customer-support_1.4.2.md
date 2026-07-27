# Vulnerability Scan Report — `smashballoon-wpchat-livechat-customer-support` v1.4.2

- Generated: 2026-07-26 23:54:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d9fdf18e505109e4cf3379b201ee76b9777eaafc62459a08e71667ae3e582900`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### ⚪ RCE — `src/Common/RestAPI/SettingsEndpoint.php:466` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Common/RestAPI/SettingsEndpoint.php
+++ b/src/Common/RestAPI/SettingsEndpoint.php
@@ -466 +466 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitizationMap[ $key ] ) + allowlist
 			return call_user_func( $sanitizationMap[ $key ], $value );
```

---

```
======================================
Round Summary

Target:          smashballoon-wpchat-livechat-customer-support
Version:         1.4.2
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      return call_user_func( $sanitizationMap[ $key ], $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
