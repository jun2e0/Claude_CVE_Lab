# Vulnerability Scan Report — `conditional-shipping-for-woocommerce` v3.7.0

- Generated: 2026-08-12 01:40:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `99168dbe55b1bd76ae6f3f2a72d187e5659a97bf3f44e47272bac3115c4f8448`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/admin/class-woo-conditional-shipping-admin.php:205` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-woo-conditional-shipping-admin.php
+++ b/includes/admin/class-woo-conditional-shipping-admin.php
@@ -205 +205 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option( 'wcs_debug_mode', $debug );
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-woo-conditional-shipping-admin.php:206` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-woo-conditional-shipping-admin.php
+++ b/includes/admin/class-woo-conditional-shipping-admin.php
@@ -206 +206 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option( 'wcs_disable_all', ( isset( $_POST['wcs_disable_all'] ) && $_POST['wcs_disable_all'] ) );
```

### 🔵 CONTENT_DELETE — `includes/admin/class-woo-conditional-shipping-admin.php:125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-woo-conditional-shipping-admin.php
+++ b/includes/admin/class-woo-conditional-shipping-admin.php
@@ -125 +125 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         wp_delete_post( $ruleset_id, false );
```

---

```
======================================
Round Summary

Target:          conditional-shipping-for-woocommerce
Version:         3.7.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option( 'wcs_debug_mode', $debug );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
