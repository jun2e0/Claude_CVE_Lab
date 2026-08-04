# Vulnerability Scan Report — `cb-change-mail-sender` v1.3.0

- Generated: 2026-08-04 04:52:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5eff195103676c7e10e2c53acb53e328eacaafc293a7154d6e6a245946b43cf9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 PLUGIN_INSTALL — `src/Admin/SMTP.php:195` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches activate_plugin, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SMTP.php
+++ b/src/Admin/SMTP.php
@@ -195 +195 @@
+		// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 		$activate = activate_plugins( sanitize_text_field( wp_unslash( $_POST['plugin'] ) ) );
```

---

```
======================================
Round Summary

Target:          cb-change-mail-sender
Version:         1.3.0
Finding:         plugin_install via activate_plugin
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $activate = activate_plugins( sanitize_text_field( wp_unslash( $_POST['plugin'] 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
