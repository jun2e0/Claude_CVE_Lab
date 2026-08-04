# Vulnerability Scan Report — `debug` v1.12

- Generated: 2026-08-04 02:20:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b42c020a0f716046c379aa2e241bf038a744ab85591589d389f2f2ba60935e06`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `functions/function.php:99` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -99 +99 @@
+                        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                         update_option('debug_notification', array('enable' => $enable_notification, 'email' => $email_notification));
```

---

```
======================================
Round Summary

Target:          debug
Version:         1.12
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_option('debug_notification', array('enable' => $enable_notification, 'ema
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
