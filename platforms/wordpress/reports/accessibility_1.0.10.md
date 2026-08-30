# Vulnerability Scan Report — `accessibility` v1.0.10

- Generated: 2026-08-30 23:35:52Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `66cc10d2f04fb7d08f10d0d7d5f9009be06d2c7b2e21f0a262463d40768f22ee`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `accessibility.php:251` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/accessibility.php
+++ b/accessibility.php
@@ -251 +251 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('oc-accessibility-language', sanitize_text_field($_POST["ac_language"]));
```

### 🟠 OPTIONS_WRITE — `trunk/accessibility.php:251` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/trunk/accessibility.php
+++ b/trunk/accessibility.php
@@ -251 +251 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('oc-accessibility-language', sanitize_text_field($_POST["ac_language"]));
```

## Cross-verified false positives

### ⚫ XSS — `includes/accessibility-attachments-alt.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/accessibility-attachments-alt.php
+++ b/includes/accessibility-attachments-alt.php
@@ -71 +71 @@
+      // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
       <form class="oc-accessiblity-attachments-form" method="post" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `includes/accessibility-settings.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/accessibility-settings.php
+++ b/includes/accessibility-settings.php
@@ -13 +13 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <form class="oc-accessibilty-form" method="post" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `trunk/includes/accessibility-attachments-alt.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/trunk/includes/accessibility-attachments-alt.php
+++ b/trunk/includes/accessibility-attachments-alt.php
@@ -71 +71 @@
+      // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
       <form class="oc-accessiblity-attachments-form" method="post" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `trunk/includes/accessibility-settings.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/trunk/includes/accessibility-settings.php
+++ b/trunk/includes/accessibility-settings.php
@@ -13 +13 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <form class="oc-accessibilty-form" method="post" action="<?php echo esc_attr($_SERVER['REQUEST_URI']); ?>">
```

---

```
======================================
Round Summary

Target:          accessibility
Version:         1.0.10
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 4
Root Cause:      update_option('oc-accessibility-language', sanitize_text_field($_POST["ac_langua
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
