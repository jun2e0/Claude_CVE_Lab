# Vulnerability Scan Report — `easy-google-fonts` v2.0.4

- Generated: 2026-07-31 12:29:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b0770b0d8f528124e87b8d4c9f534c67a2c0040273c9a319c450ddb399064a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `src/includes/api.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/includes/api.php
+++ b/src/includes/api.php
@@ -60 +60 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						return update_option( 'tt-font-google-api-key', $request->get_param( 'api_key' ) );
```

---

```
======================================
Round Summary

Target:          easy-google-fonts
Version:         2.0.4
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      return update_option( 'tt-font-google-api-key', $request->get_param( 'api_key' )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
