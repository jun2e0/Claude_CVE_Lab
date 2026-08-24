# Vulnerability Scan Report — `wp-nice-loader` v0.1.0.4

- Generated: 2026-08-24 00:10:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a1d1f30a12c95b3fd2171fb2ae4b3e7f96fe1cabf25fa2c789e7ce7b9118dd92`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `nice_loader_admin.php:24` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/nice_loader_admin.php
+++ b/nice_loader_admin.php
@@ -24 +24 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('nice_loader_home_only', $nice_loader_home_only);
```

### 🔵 XSS — `nice_loader_admin.php:50` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/nice_loader_admin.php
+++ b/nice_loader_admin.php
@@ -50 +50 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <form name="nice_loader_settings_form" method="post" action="<?php echo str_replace( '%7E', '~', $_SERVER['REQUEST_URI']); ?>">
```

### 🔵 XSS — `nice_loader_admin.php:167` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/nice_loader_admin.php
+++ b/nice_loader_admin.php
@@ -167 +167 @@
+                            // FIX: esc_html( $nice_loader_home_only )   /* or esc_attr / wp_kses_post depending on context */
                             <input name="nice_loader_home_only" type="checkbox" value="<?php echo $nice_loader_home_only; ?>" <?php if ( 1 == $nice_loader_home_only ) echo 'checked="checked"'; ?> />
```

---

```
======================================
Round Summary

Target:          wp-nice-loader
Version:         0.1.0.4
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      update_option('nice_loader_home_only', $nice_loader_home_only);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
