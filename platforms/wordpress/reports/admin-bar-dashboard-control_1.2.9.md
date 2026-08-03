# Vulnerability Scan Report — `admin-bar-dashboard-control` v1.2.9

- Generated: 2026-08-03 10:13:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `13cf233245e8fc3919e0f3b333edb76378e92aca7b0b2b5b72ebe2ac1caf03c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 PLUGIN_INSTALL — `fuse/FuseWP.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches install_plugin, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/fuse/FuseWP.php
+++ b/fuse/FuseWP.php
@@ -113 +113 @@
+        // FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
         $installer->install($_POST['plugin']); // phpcs:ignore
```

---

```
======================================
Round Summary

Target:          admin-bar-dashboard-control
Version:         1.2.9
Finding:         plugin_install via install_plugin
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $installer->install($_POST['plugin']); // phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
