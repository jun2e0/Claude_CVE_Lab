# Vulnerability Scan Report — `wp-terms-popup` v2.11.0

- Generated: 2026-08-04 00:55:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f2bebd174f142e4ccb3b65e5241633833f1f532317c2ff5c914df596f6b2bcfa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-wp-terms-popup-admin.php:534` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-terms-popup-admin.php
+++ b/admin/class-wp-terms-popup-admin.php
@@ -534 +534 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo add_query_arg(['post_type' => 'termpopup', 'page' => $this->plugin_name.'-settings'], admin_url('edit.php')); ?>" class="nav-tab<?php echo($_GET['page'] == $this->plugin_name.'-settings' ? '  nav-tab-active' : ''); ?>"><?php _e('Settings', $this->plugin_name); ?></a>
```

### 🟠 XSS — `admin/class-wp-terms-popup-admin.php:535` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-terms-popup-admin.php
+++ b/admin/class-wp-terms-popup-admin.php
@@ -535 +535 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo add_query_arg(['post_type' => 'termpopup', 'page' => $this->plugin_name.'-designer'], admin_url('edit.php')); ?>" class="nav-tab<?php echo($_GET['page'] == $this->plugin_name.'-designer' ? '  nav-tab-active' : ''); ?>"><?php _e('Designer', $this->plugin_name); ?></a>
```

### 🟠 XSS — `admin/class-wp-terms-popup-admin.php:536` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-terms-popup-admin.php
+++ b/admin/class-wp-terms-popup-admin.php
@@ -536 +536 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="<?php echo add_query_arg(['post_type' => 'termpopup', 'page' => $this->plugin_name.'-collector'], admin_url('edit.php')); ?>" class="nav-tab<?php echo($_GET['page'] == $this->plugin_name.'-collector' ? '  nav-tab-active' : ''); ?>"><?php _e('Collector', $this->plugin_name); ?></a>
```

### 🔵 OPTIONS_WRITE — `admin/class-wp-terms-popup-admin.php:511` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-terms-popup-admin.php
+++ b/admin/class-wp-terms-popup-admin.php
@@ -511 +511 @@
+                        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                         update_option($setting, array_map('sanitize_text_field', $_POST[$setting]));
```

### 🔵 OPTIONS_WRITE — `admin/class-wp-terms-popup-admin.php:513` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-terms-popup-admin.php
+++ b/admin/class-wp-terms-popup-admin.php
@@ -513 +513 @@
+                        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                         update_option($setting, sanitize_text_field($_POST[$setting]));
```

---

```
======================================
Round Summary

Target:          wp-terms-popup
Version:         2.11.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      <a href="<?php echo add_query_arg(['post_type' => 'termpopup', 'page' => $this->
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
