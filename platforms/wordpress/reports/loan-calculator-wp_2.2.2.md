# Vulnerability Scan Report — `loan-calculator-wp` v2.2.2

- Generated: 2026-07-26 02:52:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c2ee016e87d5474e1167770e10a12425cde4c00bd1637e5c7311b43babc4dbc0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-loan-calculator-admin.php:146` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:plugin_notice_review_yes`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_display_notice_option() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-loan-calculator-admin.php:147` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:avoid_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_user_choice_weekly() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:297` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -297 +297 @@
+        // FIX: esc_html( $general_settings_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url(add_query_arg(array('action' => 'general_settings'), admin_url('admin.php?page=ww_loan_calculator_page'))); ?>" class="nav-tab<?php if ($general_settings_Screen) echo ' nav-tab-active'; ?>"><?php esc_html_e('General Settings', 'loan-calculator-wp'); ?></a>
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -298 +298 @@
+        // FIX: esc_html( $display_settings_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url(add_query_arg(array('action' => 'display_settings'), admin_url('admin.php?page=ww_loan_calculator_page'))); ?>" class="nav-tab<?php if ($display_settings_Screen) echo ' nav-tab-active'; ?>"><?php esc_html_e('Display Settings', 'loan-calculator-wp'); ?></a>
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -299 +299 @@
+        // FIX: esc_html( $default_value_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url(add_query_arg(array('action' => 'default_value'), admin_url('admin.php?page=ww_loan_calculator_page'))); ?>" class="nav-tab<?php if ($default_value_Screen) echo ' nav-tab-active'; ?>"><?php esc_html_e('Default Value Settings', 'loan-calculator-wp'); ?></a>
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -300 +300 @@
+        // FIX: esc_html( $tab_setting_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url(add_query_arg(array('action' => 'tab_setting'), admin_url('admin.php?page=ww_loan_calculator_page'))); ?>" class="nav-tab<?php if ($tab_setting_Screen) echo ' nav-tab-active'; ?>"><?php esc_html_e('Tab Field', 'loan-calculator-wp'); ?></a>
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:301` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -301 +301 @@
+        // FIX: esc_html( $calculator_disclaimer_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url(add_query_arg(array('action' => 'calculator_disclaimer'), admin_url('admin.php?page=ww_loan_calculator_page'))); ?>" class="nav-tab<?php if ($calculator_disclaimer_Screen) echo ' nav-tab-active'; ?>"><?php esc_html_e('Contact Us / Disclaimer', 'loan-calculator-wp'); ?></a>
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:302` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -302 +302 @@
+        // FIX: esc_html( $label_settings_screen )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url(add_query_arg(array('action' => 'label_settings'), admin_url('admin.php?page=ww_loan_calculator_page'))); ?>" class="nav-tab<?php if ($label_settings_screen) echo ' nav-tab-active'; ?>"><?php esc_html_e('Label Settings', 'loan-calculator-wp'); ?></a>
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -303 +303 @@
+        // FIX: esc_html( $delete_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <a href="<?php echo esc_url(add_query_arg(array('action' => 'misc_setting'), admin_url('admin.php?page=ww_loan_calculator_page'))); ?>" class="nav-tab<?php if ($delete_Screen) echo ' nav-tab-active'; ?>"><?php esc_html_e('Misc Settings', 'loan-calculator-wp'); ?></a>
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -312 +312 @@
+        // FIX: esc_html( $general_settings_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <table class="form-table sa-manage-level-product-box" id="calculation_fee" style="display: <?php echo ($general_settings_Screen) ? esc_html('table') : esc_html('none'); ?>">
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:507` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -507 +507 @@
+        // FIX: esc_html( $display_settings_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <table class="form-table sa-manage-level-product-box" id="color" style="display: <?php echo ($display_settings_Screen) ? esc_html('table') : esc_html('none'); ?>">
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:731` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -731 +731 @@
+        // FIX: esc_html( $default_value_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <table class="form-table sa-manage-level-product-box" id="amount" style="display: <?php echo ($default_value_Screen) ? esc_html('table') : esc_html('none'); ?>">
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:1027` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -1027 +1027 @@
+        // FIX: esc_html( $tab_setting_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <table class="form-table sa-manage-level-product-box" id="tab" style="display: <?php echo ($tab_setting_Screen) ? esc_html('table') : esc_html('none'); ?>">
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:1108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -1108 +1108 @@
+        // FIX: esc_html( $calculator_disclaimer_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <table class="form-table sa-manage-level-product-box" id="calculator_disclaimer" style="display: <?php echo ($calculator_disclaimer_Screen) ? esc_html('table') : esc_html('none'); ?>">
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:1218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -1218 +1218 @@
+        // FIX: esc_html( $label_settings_screen )   /* or esc_attr / wp_kses_post depending on context */
         <table class="form-table sa-manage-level-product-box" id="label_settings" style="display: <?php echo ($label_settings_screen) ? esc_html('table') : esc_html('none'); ?>">
```

### ⚫ XSS — `includes/admin/forms/ww-loan-calculator-setting.php:1500` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/ww-loan-calculator-setting.php
+++ b/includes/admin/forms/ww-loan-calculator-setting.php
@@ -1500 +1500 @@
+        // FIX: esc_html( $delete_Screen )   /* or esc_attr / wp_kses_post depending on context */
         <table class="form-table sa-manage-level-product-box" id="delete_settings" style="display: <?php echo ($delete_Screen) ? esc_html('table') : esc_html('none'); ?>">
```

---

```
======================================
Round Summary

Target:          loan-calculator-wp
Version:         2.2.2
Finding:         broken_access_control via authed-ajax:plugin_notice_review_yes
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 14
Root Cause:      wp_ajax_plugin_notice_review_yes -> update_display_notice_option()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
