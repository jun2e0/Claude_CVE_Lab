# Vulnerability Scan Report — `wp-copy-protect-with-color-design` v2.4.2

- Generated: 2026-08-06 00:29:11Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `4c40847095ee13161153d04ddf4f42a86eeb1d02df24c890305a95c5354e2aa4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🔵 inconclusive_authgated | 13 |
| ⚫ likely_false_positive | 12 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `manage/admin.php:91` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -91 +91 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_click', $protect_plugin_value_click);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:92` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -92 +92 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_select_text', $protect_plugin_value_select_text);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:93` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -93 +93 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_subject', $protect_plugin_value_subject);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -94 +94 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_color', $protect_plugin_value_color);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:95` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -95 +95 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_user', $protect_plugin_value_user);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:96` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -96 +96 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_admin', $protect_plugin_value_admin);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:97` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -97 +97 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('wp_content_plus_btn_f12', $protect_plugin_value_f12);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:98` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -98 +98 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('javascript_protection_proversion', $javascript_protection_proversion);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:99` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -99 +99 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_print_no', $protect_plugin_value_print_no);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:100` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -100 +100 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_pages', $protect_plugin_value_pages);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:101` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -101 +101 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_posts', $protect_plugin_value_posts);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:102` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -102 +102 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_include', $protect_plugin_value_include);
```

### 🔵 OPTIONS_WRITE — `manage/admin.php:103` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -103 +103 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('protect_plugin_value_include_posts', $protect_plugin_value_include_posts);
```

### 🔶 XSS — `wp_copy_design.php:420` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=protect_plugin_value_subject)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `wp_copy_design.php:505` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=protect_plugin_value_subject)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `manage/admin.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -136 +136 @@
+				// FIX: esc_html( $protect_plugin_value_click )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="radio" name="protect_plugin_value_click" value="<?php echo (esc_attr("1")); ?>" <?php if($protect_plugin_value_click == 1) echo('checked'); ?> />
```

### ⚫ XSS — `manage/admin.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -138 +138 @@
+				// FIX: esc_html( $protect_plugin_value_click )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="radio" name="protect_plugin_value_click" value="<?php echo (esc_attr("2")); ?>" <?php if($protect_plugin_value_click == 2) echo('checked'); ?> />
```

### ⚫ XSS — `manage/admin.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -140 +140 @@
+				// FIX: esc_html( $protect_plugin_value_subject )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="protect_plugin_value_subject" type="text" id="protect_plugin_value_subject" value="<?php echo _e(esc_attr($protect_plugin_value_subject));?>" size="30"/>
```

### ⚫ XSS — `manage/admin.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -147 +147 @@
+				// FIX: esc_html( $protect_plugin_value_select_text )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="checkbox" id="protect_plugin_value_select_text" name="protect_plugin_value_select_text" value="<?php echo esc_attr('protect_plugin_value_select_text'); ?>" <?php if($protect_plugin_value_select_text == true) { echo('checked="checked"'); } ?> />
```

### ⚫ XSS — `manage/admin.php:165` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -165 +165 @@
+			  // FIX: esc_html( $protect_plugin_value_color )   /* or esc_attr / wp_kses_post depending on context */
 			  <td><input type="text" name="protect_plugin_value_color" value="<?php echo esc_attr($protect_plugin_value_color); ?>"class="ProtectColorPicker" ></td>
```

### ⚫ XSS — `manage/admin.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -184 +184 @@
+				// FIX: esc_html( $protect_plugin_value_print_no )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="checkbox" id="protect_plugin_value_print_no" name="protect_plugin_value_print_no" value="<?php echo esc_attr('protect_plugin_value_print_no'); ?>" <?php if($protect_plugin_value_print_no == true) { echo('checked="checked"'); } ?> />
```

### ⚫ XSS — `manage/admin.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -191 +191 @@
+				// FIX: esc_html( $protect_plugin_value_user )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="checkbox" id="protect_plugin_value_user" name="protect_plugin_value_user" value="<?php echo esc_attr('protect_plugin_value_user'); ?>" <?php if($protect_plugin_value_user == true) { echo('checked="checked"'); } ?> />
```

### ⚫ XSS — `manage/admin.php:198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -198 +198 @@
+				// FIX: esc_html( $protect_plugin_value_admin )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="checkbox" id="protect_plugin_value_admin" name="protect_plugin_value_admin" value="<?php echo esc_attr('protect_plugin_value_admin'); ?>" <?php if($protect_plugin_value_admin == true) { echo('checked="checked"'); } ?> />
```

### ⚫ XSS — `manage/admin.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -205 +205 @@
+				// FIX: esc_html( $protect_plugin_value_pages )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="protect_plugin_value_pages" type="text" value="<?php echo _e(esc_attr($protect_plugin_value_pages));?>" size="30"/>
```

### ⚫ XSS — `manage/admin.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -212 +212 @@
+				// FIX: esc_html( $protect_plugin_value_posts )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="protect_plugin_value_posts" type="text" value="<?php echo _e(esc_attr($protect_plugin_value_posts));?>" size="30"/>
```

### ⚫ XSS — `manage/admin.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -219 +219 @@
+				// FIX: esc_html( $protect_plugin_value_include )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="protect_plugin_value_include" type="text" value="<?php echo _e(esc_attr($protect_plugin_value_include));?>" size="30"/>
```

### ⚫ XSS — `manage/admin.php:226` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/manage/admin.php
+++ b/manage/admin.php
@@ -226 +226 @@
+				// FIX: esc_html( $protect_plugin_value_include_posts )   /* or esc_attr / wp_kses_post depending on context */
 				<input name="protect_plugin_value_include_posts" type="text" value="<?php echo _e(esc_attr($protect_plugin_value_include_posts));?>" size="30"/>
```

---

```
======================================
Round Summary

Target:          wp-copy-protect-with-color-design
Version:         2.4.2
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      15  FalsePositives(x-verified): 12
Root Cause:      update_option('protect_plugin_value_click', $protect_plugin_value_click);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
