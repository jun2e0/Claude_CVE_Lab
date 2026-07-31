# Vulnerability Scan Report — `wp-maintenance` v6.1.10.1

- Generated: 2026-07-31 07:18:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32cbbdcd62b3ef46fb2d1c9da6010a351523d4e2fcd4787a7fbf24d21c613b9d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `views/wp-maintenance-css.php:9` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/wp-maintenance-css.php
+++ b/views/wp-maintenance-css.php
@@ -9 +9 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option('wp_maintenance_settings_css', sanitize_textarea_field(stripslashes($_POST["wp_maintenance_settings_css"])));
```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `classes/wp-maintenance.php:729` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_sideload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/wp-maintenance.php
+++ b/classes/wp-maintenance.php
@@ -729 +729 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $file            = wp_handle_sideload( $import, array( 'mimes' => array( 'json' => 'application/json' ) ) );
```

---

```
======================================
Round Summary

Target:          wp-maintenance
Version:         6.1.10.1
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      update_option('wp_maintenance_settings_css', sanitize_textarea_field(stripslashe
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
