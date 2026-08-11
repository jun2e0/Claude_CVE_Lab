# Vulnerability Scan Report — `woo-product-timer` v5.4.3

- Generated: 2026-08-11 07:12:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fa01fd5c599a7ddacdcda5cd06f547cd842ffcd88e347b5bb2e8fbe7c2166d82`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 2 |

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

### 🔵 OPTIONS_WRITE — `wpc-product-timer.php:1658` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wpc-product-timer.php
+++ b/wpc-product-timer.php
@@ -1658 +1658 @@
+                        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                         update_option( 'woopt_actions', self::sanitize_array( map_deep( wp_unslash( $_POST['woopt_actions'] ?? [] ), 'sanitize_text_field' ) ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `wpc-product-timer.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woopt_save_actions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_actions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpc-product-timer.php:180` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woopt_edit_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_timer() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-product-timer
Version:         5.4.3
Finding:         plugin_install via activate_plugin
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      activate_plugin( sanitize_text_field( wp_unslash( $_GET['plugin'] ?? '' ) ), '',
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
