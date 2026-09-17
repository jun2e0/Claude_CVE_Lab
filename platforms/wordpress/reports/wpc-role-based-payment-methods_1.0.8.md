# Vulnerability Scan Report — `wpc-role-based-payment-methods` v1.0.8

- Generated: 2026-09-17 12:37:18Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8eff57f54a1730c57e2897de4fbf720e59334fed98d196bbd553f34af669695d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 PLUGIN_INSTALL — `includes/wpc-core/class-wpc-kit.php:52` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches activate_plugin, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wpc-core/class-wpc-kit.php
+++ b/includes/wpc-core/class-wpc-kit.php
@@ -52 +52 @@
+                // FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
                 activate_plugin( sanitize_text_field( wp_unslash( $_GET['plugin'] ?? '' ) ), '', false, true );
```

---

```
======================================
Round Summary

Target:          wpc-role-based-payment-methods
Version:         1.0.8
Finding:         plugin_install via activate_plugin
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      activate_plugin( sanitize_text_field( wp_unslash( $_GET['plugin'] ?? '' ) ), '',
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
