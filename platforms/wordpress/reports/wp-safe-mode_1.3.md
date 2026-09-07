# Vulnerability Scan Report — `wp-safe-mode` v1.3

- Generated: 2026-09-07 13:25:11Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b2018acaf1ae96d48af6bb016805996c8fbdbf2b4515bc9bb1766043f85305de`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 5 |

## Findings (candidates / confirmed)

### 🟡 XSS — `wp-safe-mode-admin.php:400` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-safe-mode-admin.php
+++ b/wp-safe-mode-admin.php
@@ -400 +400 @@
+// FIX: esc_html( $placeholder )   /* or esc_attr / wp_kses_post depending on context */
 placeholder="<?php echo sprintf($placeholder, $_SERVER['REMOTE_ADDR']); ?>"><?php echo implode("\r\n", $settings[$ip_var]); ?></textarea>
```

### 🟡 XSS — `wp-safe-mode-admin.php:406` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-safe-mode-admin.php
+++ b/wp-safe-mode-admin.php
@@ -406 +406 @@
+// FIX: esc_html( $placeholder )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo sprintf($placeholder, '<code>'. $_SERVER['REMOTE_ADDR'] .'</code>'); ?>
```

### 🟢 OPTIONS_WRITE — `wp-safe-mode-admin.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/wp-safe-mode-admin.php
+++ b/wp-safe-mode-admin.php
@@ -114 +114 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option('wp_safe_mode_settings', $settings);
```

### 🟢 OPTIONS_WRITE — `wp-safe-mode-admin.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-safe-mode-admin.php
+++ b/wp-safe-mode-admin.php
@@ -120 +120 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wp_safe_mode_settings', $settings);
```

### 🟢 OPTIONS_WRITE — `wp-safe-mode-admin.php:582` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $enable)]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/wp-safe-mode-admin.php
+++ b/wp-safe-mode-admin.php
@@ -582 +582 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option('wp_safe_mode_settings', $settings);
```

### 🟢 OPTIONS_WRITE — `wp-safe-mode-loader.php:386` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-safe-mode-loader.php
+++ b/wp-safe-mode-loader.php
@@ -386 +386 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wp_safe_mode_settings', $settings);
```

### 🟢 OPTIONS_WRITE — `wp-safe-mode-loader.php:391` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/wp-safe-mode-loader.php
+++ b/wp-safe-mode-loader.php
@@ -391 +391 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option('wp_safe_mode_settings', $settings);
```

---

```
======================================
Round Summary

Target:          wp-safe-mode
Version:         1.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      placeholder="<?php echo sprintf($placeholder, $_SERVER['REMOTE_ADDR']); ?>"><?ph
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
