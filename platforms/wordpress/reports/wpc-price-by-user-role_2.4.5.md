# Vulnerability Scan Report — `wpc-price-by-user-role` v2.4.5

- Generated: 2026-09-17 10:20:21Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `210e07d1fb0f344220ae0f887f5895909848f8a74638fc8011699b1cdcd87014`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/templates/global-settings.php:7` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/templates/global-settings.php
+++ b/includes/templates/global-settings.php
@@ -7 +7 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wpcpu_prices', Wpcpu_Helper()::sanitize_array( wp_unslash( $_POST['wpcpu_prices'] ?? '' ) ) );
```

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

Target:          wpc-price-by-user-role
Version:         2.4.5
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( 'wpcpu_prices', Wpcpu_Helper()::sanitize_array( wp_unslash( $_POS
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
