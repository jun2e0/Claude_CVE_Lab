# Vulnerability Scan Report — `purge-varnish` v1.1.5

- Generated: 2026-08-11 22:40:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2e1d847d69a851ab8a2db4283ce3b533ff9b4154c522e11e5dbdf7dbf69946eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/expire.php:91` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/expire.php
+++ b/includes/expire.php
@@ -91 +91 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <form action="<?php echo str_replace('%7E', '~', $_SERVER['REQUEST_URI']); ?>" method="post">
```

### 🟠 XSS — `includes/purge_all.php:19` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/purge_all.php
+++ b/includes/purge_all.php
@@ -19 +19 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <form action="<?php echo str_replace('%7E', '~', $_SERVER['REQUEST_URI']); ?>" method="post">
```

### 🟠 XSS — `includes/purge_urls.php:23` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/purge_urls.php
+++ b/includes/purge_urls.php
@@ -23 +23 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     <form action="<?php echo str_replace('%7E', '~', $_SERVER['REQUEST_URI']); ?>" method="post" name="settings_form" id="settings_form">
```

### 🟠 XSS — `includes/terminal.php:38` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/terminal.php
+++ b/includes/terminal.php
@@ -38 +38 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <form action="<?php echo str_replace('%7E', '~', $_SERVER['REQUEST_URI']); ?>" method="post" >
```

### 🟠 XSS — `includes/terminal.php:44` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches print with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/terminal.php
+++ b/includes/terminal.php
@@ -44 +44 @@
+                            // FIX: esc_html( $validate_msg )   /* or esc_attr / wp_kses_post depending on context */
                             <td><?php print $validate_msg; ?> </td>
```

### 🟡 XSS — `includes/purge_urls.php:32` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/purge_urls.php
+++ b/includes/purge_urls.php
@@ -32 +32 @@
+// FIX: esc_html( $msg )   /* or esc_attr / wp_kses_post depending on context */
 <td><div style="border: 1px solid #ccc; padding:0px 0px 0px 20px"><?php print $msg; ?> </div></td>
```

### ⚪ OPTIONS_WRITE — `includes/terminal.php:17` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/terminal.php
+++ b/includes/terminal.php
@@ -17 +17 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('varnish_version', sanitize_text_field($_POST['varnish_version']));
```

### ⚪ OPTIONS_WRITE — `includes/terminal.php:18` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/terminal.php
+++ b/includes/terminal.php
@@ -18 +18 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('varnish_control_terminal', sanitize_text_field($_POST['varnish_control_terminal']));
```

### ⚪ OPTIONS_WRITE — `includes/terminal.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/terminal.php
+++ b/includes/terminal.php
@@ -19 +19 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('varnish_control_key', sanitize_text_field($_POST['varnish_control_key']));
```

### ⚪ OPTIONS_WRITE — `includes/terminal.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/terminal.php
+++ b/includes/terminal.php
@@ -20 +20 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('varnish_socket_timeout', (int) $_POST['varnish_socket_timeout']);
```

### ⚪ OPTIONS_WRITE — `includes/terminal.php:21` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/terminal.php
+++ b/includes/terminal.php
@@ -21 +21 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('varnish_bantype', sanitize_text_field($_POST['varnish_bantype']));
```

---

```
======================================
Round Summary

Target:          purge-varnish
Version:         1.1.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      <form action="<?php echo str_replace('%7E', '~', $_SERVER['REQUEST_URI']); ?>" m
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
