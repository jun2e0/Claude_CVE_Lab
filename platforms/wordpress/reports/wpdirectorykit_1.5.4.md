# Vulnerability Scan Report — `wpdirectorykit` v1.5.4

- Generated: 2026-07-20 14:58:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bfbd1bacc95034620521df02732419953ab1bed208918b1372a4269a60be99d4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 11 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 39 |

## Findings (candidates / confirmed)

### 🟠 XSS — `application/views/search_fields/CATEGORY.php:163` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/CATEGORY.php
+++ b/application/views/search_fields/CATEGORY.php
@@ -163 +163 @@
+                // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo wdk_treefield_select_ajax ($field_key.'[]', 'category_m', $field_value, 'category_title','idcategory', '', __('All Categories', 'wpdirectorykit'), $filter_ids);?>
```

### 🟠 XSS — `application/views/search_fields/CATEGORY.php:169` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/CATEGORY.php
+++ b/application/views/search_fields/CATEGORY.php
@@ -169 +169 @@
+                // FIX: esc_html( $field_value )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo wdk_treefield_option_checkboxes  ('search_category', 'category_m', $field_value, 'category_title', '', __('All Categories', 'wpdirectorykit'), $filter_ids);?>
```

### 🟠 XSS — `application/views/search_fields/CATEGORY.php:171` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/CATEGORY.php
+++ b/application/views/search_fields/CATEGORY.php
@@ -171 +171 @@
+                // FIX: esc_html( $field_value )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo wdk_treefield_option ('search_category', 'category_m', $field_value, 'category_title', '', __('All Categories', 'wpdirectorykit'), $filter_ids, FALSE, '', $hide_fields);?>
```

### 🟠 XSS — `application/views/search_fields/CATEGORY_CHECKBOXES.php:69` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/CATEGORY_CHECKBOXES.php
+++ b/application/views/search_fields/CATEGORY_CHECKBOXES.php
@@ -69 +69 @@
+        // FIX: esc_html( $field_value )   /* or esc_attr / wp_kses_post depending on context */
         <?php echo wdk_treefield_option_checkboxes  ('search_category', 'category_m', $field_value, 'category_title', '', __('All Categories', 'wpdirectorykit'), $filter_ids, FALSE, '', $hide_fields);?>
```

### 🟠 XSS — `application/views/search_fields/DROPDOWNMULTIPLE.php:58` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/DROPDOWNMULTIPLE.php
+++ b/application/views/search_fields/DROPDOWNMULTIPLE.php
@@ -58 +58 @@
+            // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
             <?php echo wdk_select_option_multiple($field_key.'[]', $values, $field_value, "class='select_multi' data-placeholder='".esc_attr($empty_value)."'"); ?>
```

### 🟠 XSS — `application/views/search_fields/LOCATION.php:170` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/LOCATION.php
+++ b/application/views/search_fields/LOCATION.php
@@ -170 +170 @@
+                // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo wdk_treefield_select_ajax ($field_key.'[]', 'location_m', $field_value, 'location_title','idlocation', '', __('All Locations', 'wpdirectorykit'), $filter_ids);?>
```

### 🟠 XSS — `application/views/search_fields/LOCATION.php:176` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/LOCATION.php
+++ b/application/views/search_fields/LOCATION.php
@@ -176 +176 @@
+                // FIX: esc_html( $field_value )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo wdk_treefield_option_checkboxes ('search_location', 'location_m', $field_value, 'location_title', '', __('All Locations', 'wpdirectorykit'), $filter_ids);?>
```

### 🟠 XSS — `application/views/search_fields/LOCATION.php:178` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/LOCATION.php
+++ b/application/views/search_fields/LOCATION.php
@@ -178 +178 @@
+                // FIX: esc_html( $field_value )   /* or esc_attr / wp_kses_post depending on context */
                 <?php echo wdk_treefield_option ('search_location', 'location_m', $field_value, 'location_title', '', __('All Locations', 'wpdirectorykit'), $filter_ids, FALSE, '', $hide_fields);?>
```

### 🟠 XSS — `application/views/search_fields/LOCATION_CHECKBOXES.php:69` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/LOCATION_CHECKBOXES.php
+++ b/application/views/search_fields/LOCATION_CHECKBOXES.php
@@ -69 +69 @@
+        // FIX: esc_html( $field_value )   /* or esc_attr / wp_kses_post depending on context */
         <?php echo wdk_treefield_option_checkboxes ('search_location', 'location_m', $field_value, 'location_title', '', __('All Locations', 'wpdirectorykit'), $filter_ids, FALSE, '', $hide_fields);?>
```

### 🟠 XSS — `application/views/wdk/index.php:188` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk/index.php
+++ b/application/views/wdk/index.php
@@ -188 +188 @@
+                            // FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
                             <?php echo wmvc_select_option('c_field_' . $field_id . '_field', $fields_list, wmvc_show_data('c_field_' . $field_id . '_field', $_GET, ''), 'class="cus_p_field"', __('Field', 'wpdirectorykit')); ?>
```

### 🟠 XSS — `application/views/wdk/index.php:189` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk/index.php
+++ b/application/views/wdk/index.php
@@ -189 +189 @@
+                            // FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
                             <?php echo wmvc_select_option('c_field_' . $field_id . '_like', array('==' => '=', '>' => '>', '<' => '<'), wmvc_show_data('c_field_' . $field_id . '_like', $_GET, ''), 'class="cus_p_like"'); ?>
```

### 🟢 OPEN_REDIRECT — `filters.php:449` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/filters.php
+++ b/filters.php
@@ -449 +449 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $new_url, home_url() ) )
 wp_redirect($new_url);
```

### 🟣 BROKEN_ACCESS_CONTROL — `elementor-elements/elementor-init.php:85` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wdk_handle_live_editor`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wdk_handle_live_editor() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `elementor-elements/elementor-init.php:86` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wdk_update_filter`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax get_posts_list() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `application/controllers/Wdk_frontendajax.php:1116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/application/controllers/Wdk_frontendajax.php
+++ b/application/controllers/Wdk_frontendajax.php
@@ -1116 +1116 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_get( $url );
```

### ⚫ XSS — `application/views/fields_edit/CHECKBOX_MULTIPLE_SINGLE_FIELD.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/fields_edit/CHECKBOX_MULTIPLE_SINGLE_FIELD.php
+++ b/application/views/fields_edit/CHECKBOX_MULTIPLE_SINGLE_FIELD.php
@@ -52 +52 @@
+                // FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
                 <input name="<?php echo esc_attr($field_id); ?>[]" type="checkbox" id="<?php echo esc_attr($field_key); ?>" value="<?php echo esc_attr($field_key); ?>" <?php echo (strpos($values, ','.$field_key.',') !== FALSE)?'checked':''; ?>>
```

### ⚫ XSS — `application/views/search_fields/CATEGORY.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/CATEGORY.php
+++ b/application/views/search_fields/CATEGORY.php
@@ -104 +104 @@
+    // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
     <input name="<?php echo esc_attr($field_key); ?>" type="hidden" value="<?php echo esc_attr($field_value); ?>">
```

### ⚫ XSS — `application/views/search_fields/DATE.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/DATE.php
+++ b/application/views/search_fields/DATE.php
@@ -49 +49 @@
+                    // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                     <input class="wdk-control wdk-fielddate" name="<?php echo esc_attr($field_key.'_min'); ?>" type="text" id="<?php echo esc_attr($field_attr_id.'_min'); ?>" value="<?php echo (isset($_GET[$field_key.'_min'])) ? esc_attr($_GET[$field_key.'_min']) : ''; ?>" placeholder="<?php echo esc_html__('Min','wpdirectorykit').' '.esc_attr(trim($placeholder));?>">
```

### ⚫ XSS — `application/views/search_fields/DATE.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/DATE.php
+++ b/application/views/search_fields/DATE.php
@@ -52 +52 @@
+                    // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                     <input class="wdk-control wdk-fielddate" name="<?php echo esc_attr($field_key.'_max'); ?>" type="text" id="<?php echo esc_attr($field_attr_id.'_max'); ?>" value="<?php echo (isset($_GET[$field_key.'_max'])) ? esc_attr($_GET[$field_key.'_max']) : ''; ?>" placeholder="<?php echo esc_html__('Max','wpdirectorykit').' '.esc_attr(trim($placeholder));?>">
```

### ⚫ XSS — `application/views/search_fields/DROPDOWN.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/DROPDOWN.php
+++ b/application/views/search_fields/DROPDOWN.php
@@ -67 +67 @@
+                    // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo wmvc_select_option($field_key.'_min' , (array(''=> __('Min', 'wpdirectorykit').' '.$placeholder) + $values), (isset($_GET[$field_key.'_min'])) ? esc_attr($_GET[$field_key.'_min']) : '', 'class="wdk-control"'); ?>
```

### ⚫ XSS — `application/views/search_fields/DROPDOWN.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/DROPDOWN.php
+++ b/application/views/search_fields/DROPDOWN.php
@@ -70 +70 @@
+                    // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                     <?php echo wmvc_select_option($field_key.'_max',  (array(''=> __('Max', 'wpdirectorykit').' '.$placeholder) + $values), (isset($_GET[$field_key.'_max'])) ? esc_attr($_GET[$field_key.'_max']) : '', 'class="wdk-control"'); ?>
```

### ⚫ XSS — `application/views/search_fields/INPUTBOX.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/INPUTBOX.php
+++ b/application/views/search_fields/INPUTBOX.php
@@ -61 +61 @@
+                    // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                     <input class="wdk-control" name="<?php echo esc_attr($field_key.'_min'); ?>" type="text" id="<?php echo esc_attr($field_attr_id.'_min'); ?>" value="<?php echo (isset($_GET[$field_key.'_min'])) ? esc_attr($_GET[$field_key.'_min']) : ''; ?>" placeholder="<?php echo esc_html__('Min','wpdirectorykit').' '.esc_attr(trim($placeholder));?>">
```

### ⚫ XSS — `application/views/search_fields/INPUTBOX.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/INPUTBOX.php
+++ b/application/views/search_fields/INPUTBOX.php
@@ -64 +64 @@
+                    // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                     <input class="wdk-control" name="<?php echo esc_attr($field_key.'_max'); ?>" type="text" id="<?php echo esc_attr($field_attr_id.'_max'); ?>" value="<?php echo (isset($_GET[$field_key.'_max'])) ? esc_attr($_GET[$field_key.'_max']) : ''; ?>" placeholder="<?php echo esc_html__('Max','wpdirectorykit').' '.esc_attr(trim($placeholder));?>">
```

### ⚫ XSS — `application/views/search_fields/LOCATION.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/LOCATION.php
+++ b/application/views/search_fields/LOCATION.php
@@ -110 +110 @@
+    // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
     <input name="<?php echo esc_attr($field_key); ?>" type="hidden" value="<?php echo esc_attr($field_value); ?>" class="wdk_field_id_location">
```

### ⚫ XSS — `application/views/search_fields/NUMBER.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/NUMBER.php
+++ b/application/views/search_fields/NUMBER.php
@@ -85 +85 @@
+                        // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                         <input class="wdk-control" name="<?php echo esc_attr($field_key.'_min'); ?>" type="number" id="<?php echo esc_attr($field_attr_id.'_min'); ?>" value="<?php echo (isset($_GET[$field_key.'_min'])) ? esc_attr(wmvc_xss_clean($_GET[$field_key.'_min'])) : ''; ?>" placeholder="<?php echo esc_html__('Min','wpdirectorykit').' '.esc_attr(trim($placeholder)).' '.esc_attr($prefix.$suffix);?>">
```

### ⚫ XSS — `application/views/search_fields/NUMBER.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/NUMBER.php
+++ b/application/views/search_fields/NUMBER.php
@@ -88 +88 @@
+                        // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                         <input class="wdk-control" name="<?php echo esc_attr($field_key.'_max'); ?>" type="number" id="<?php echo esc_attr($field_attr_id.'_max'); ?>" value="<?php echo (isset($_GET[$field_key.'_max'])) ? esc_attr(wmvc_xss_clean($_GET[$field_key.'_max'])) : ''; ?>" placeholder="<?php echo esc_html__('Max','wpdirectorykit').' '.esc_attr(trim($placeholder)).' '.esc_attr($prefix.$suffix);?>">
```

### ⚫ XSS — `application/views/search_fields/NUMBER.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/NUMBER.php
+++ b/application/views/search_fields/NUMBER.php
@@ -98 +98 @@
+                        // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                         <?php echo wmvc_select_option($field_key.'_min' , (array(''=> __('Min', 'wpdirectorykit').' '.$placeholder.$prefix.$suffix) + $values), (isset($_GET[$field_key.'_min'])) ? esc_attr($_GET[$field_key.'_min']) : '', 'class="wdk-control"'); ?>
```

### ⚫ XSS — `application/views/search_fields/NUMBER.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/NUMBER.php
+++ b/application/views/search_fields/NUMBER.php
@@ -101 +101 @@
+                        // FIX: esc_html( $field_key )   /* or esc_attr / wp_kses_post depending on context */
                         <?php echo wmvc_select_option($field_key.'_max', (array(''=> __('Max', 'wpdirectorykit').' '.$placeholder.$prefix.$suffix) + $values), (isset($_GET[$field_key.'_max'])) ? esc_attr($_GET[$field_key.'_max']) : '', 'class="wdk-control"'); ?>
```

### ⚫ XSS — `application/views/search_fields/SLIDER_RANGE.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/SLIDER_RANGE.php
+++ b/application/views/search_fields/SLIDER_RANGE.php
@@ -86 +86 @@
+                // FIX: esc_html( $_GET[$field_key.'_min'] )   /* or esc_attr / wp_kses_post depending on context */
                 data-predifinedMin="<?php echo (isset($_GET[$field_key.'_min'])) ? esc_attr($_GET[$field_key.'_min']) : ''; ?>"
```

### ⚫ XSS — `application/views/search_fields/SLIDER_RANGE.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/SLIDER_RANGE.php
+++ b/application/views/search_fields/SLIDER_RANGE.php
@@ -87 +87 @@
+                // FIX: esc_html( $_GET[$field_key.'_max'] )   /* or esc_attr / wp_kses_post depending on context */
                 data-predifinedMax="<?php echo (isset($_GET[$field_key.'_max'])) ? esc_attr($_GET[$field_key.'_max']) : ''; ?>"
```

### ⚫ XSS — `application/views/search_fields/SLIDER_RANGE.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/SLIDER_RANGE.php
+++ b/application/views/search_fields/SLIDER_RANGE.php
@@ -91 +91 @@
+            // FIX: esc_html( $field_attr_id )   /* or esc_attr / wp_kses_post depending on context */
             <input id="<?php echo esc_attr($field_attr_id.'_min'); ?>" name="<?php echo esc_attr($field_key.'_min'); ?>" type="text" class="value-min wdk-hidden" value="<?php echo (isset($_GET[$field_key.'_min'])) ? esc_attr($_GET[$field_key.'_min']) : ''; ?>" />
```

### ⚫ XSS — `application/views/search_fields/SLIDER_RANGE.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/search_fields/SLIDER_RANGE.php
+++ b/application/views/search_fields/SLIDER_RANGE.php
@@ -92 +92 @@
+            // FIX: esc_html( $field_attr_id )   /* or esc_attr / wp_kses_post depending on context */
             <input id="<?php echo esc_attr($field_attr_id.'_max'); ?>" name="<?php echo esc_attr($field_key.'_max'); ?>" type="text" class="value-max wdk-hidden" value="<?php echo (isset($_GET[$field_key.'_max'])) ? esc_attr($_GET[$field_key.'_max']) : ''; ?>" />
```

### ⚫ XSS — `application/views/wdk/index.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk/index.php
+++ b/application/views/wdk/index.php
@@ -190 +190 @@
+                            // FIX: esc_html( $field_id )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="text" name="c_field_<?php echo esc_attr($field_id); ?>_value" value="<?php echo esc_html(wmvc_show_data('c_field_' . $field_id . '_value', $_GET, '')); ?>" class="cus_p_value" placeholder="<?php echo __('Value', 'wpdirectorykit'); ?>" />
```

### ⚫ XSS — `application/views/wdk_fields/index.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_fields/index.php
+++ b/application/views/wdk_fields/index.php
@@ -86 +86 @@
+                    // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<p class="alert alert-success">' .str_replace("+", ' ', wp_kses_post(urldecode($_GET['message']))) . '</p><br/>';
```

### ⚫ XSS — `application/views/wdk_install/index.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_install/index.php
+++ b/application/views/wdk_install/index.php
@@ -24 +24 @@
+                // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="<?php echo esc_url(admin_url("admin.php?page=wdk_settings&function=remove&redirect_url=on_install&multipurpose=".wmvc_show_data('multipurpose', $_GET, '')."&_wpnonce=".wp_create_nonce( 'remove-data' ))); ?>" onclick="return (prompt('<?php echo __('Are you sure? All Listings, fields, categories, locations will be completely removed, check url and type remove if you are sure', 'wpdirectorykit')?>', '') == '<?php echo __('remove', 'wpdirectorykit')?>');"  class="button button-primary" id="reset_data_field_button">
```

### ⚫ XSS — `application/views/wdk_listing/index.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_listing/index.php
+++ b/application/views/wdk_listing/index.php
@@ -63 +63 @@
+                                // FIX: esc_html( $_GET['parent_post_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <?php echo __('Child Listing of', 'wpdirectorykit'); ?> <a target="_blank" href="<?php echo esc_url(admin_url('admin.php?page=wdk_listing&id=' . intval($_GET['parent_post_id']))); ?>"><?php echo esc_html(wdk_field_value('post_title', intval($_GET['parent_post_id']))); ?></a>
```

### ⚫ XSS — `application/views/wdk_listing/index.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_listing/index.php
+++ b/application/views/wdk_listing/index.php
@@ -147 +147 @@
+                                                        // FIX: esc_html( $_GET['parent_post_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                                         <input readonly name="listing_parent_post_id" type="text" id="listing_parent_post_id" value="<?php echo esc_attr(intval($_GET['parent_post_id'])); ?>" placeholder="<?php echo esc_html__('listing_parent_post_id', 'wpdirectorykit'); ?>" class="regular-text">
```

### ⚫ XSS — `application/views/wdk_settings/index.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_settings/index.php
+++ b/application/views/wdk_settings/index.php
@@ -31 +31 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 <label for="wdk_tab_general"<?php if(!wmvc_show_data('wdk_tabs',$_POST, false) || wmvc_show_data('wdk_tabs',$_POST) == 'wdk_tab_general'):?> class="active" <?php endif;?>><?php echo esc_html__('General','wpdirectorykit');?></label>
```

### ⚫ XSS — `application/views/wdk_settings/index.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_settings/index.php
+++ b/application/views/wdk_settings/index.php
@@ -32 +32 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 <label for="wdk_tab_apis" <?php if(wmvc_show_data('wdk_tabs',$_POST) == 'wdk_tab_apis'):?> class="active" <?php endif;?>><?php echo esc_html__('APIs','wpdirectorykit');?></label>
```

### ⚫ XSS — `application/views/wdk_settings/index.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_settings/index.php
+++ b/application/views/wdk_settings/index.php
@@ -33 +33 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 <label for="wdk_tab_templates" <?php if(wmvc_show_data('wdk_tabs',$_POST) == 'wdk_tab_templates'):?> class="active" <?php endif;?>><?php echo esc_html__('Layout','wpdirectorykit');?></label>
```

### ⚫ XSS — `application/views/wdk_settings/index.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_settings/index.php
+++ b/application/views/wdk_settings/index.php
@@ -34 +34 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 <label for="wdk_tab_fields" <?php if(wmvc_show_data('wdk_tabs',$_POST) == 'wdk_tab_fields'):?> class="active" <?php endif;?>><?php echo esc_html__('Fields','wpdirectorykit' );?></label>
```

### ⚫ XSS — `application/views/wdk_settings/index.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_settings/index.php
+++ b/application/views/wdk_settings/index.php
@@ -35 +35 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 <label for="wdk_tab_tools" <?php if(wmvc_show_data('wdk_tabs',$_POST) == 'wdk_tab_tools'):?> class="active" <?php endif;?>><?php echo esc_html__('Tools','wpdirectorykit' );?></label>
```

### ⚫ XSS — `application/views/wdk_settings/index.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_settings/index.php
+++ b/application/views/wdk_settings/index.php
@@ -36 +36 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 <label for="wdk_tab_autosuggestion" <?php if(wmvc_show_data('wdk_tabs',$_POST) == 'wdk_tab_autosuggestion'):?> class="active" <?php endif;?>><?php echo esc_html__('Autosuggestion','wpdirectorykit' );?></label>
```

### ⚫ XSS — `application/views/wdk_settings/index.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_settings/index.php
+++ b/application/views/wdk_settings/index.php
@@ -38 +38 @@
+                    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                     <label for="wdk_tab_experimental" <?php if(wmvc_show_data('wdk_tabs',$_POST) == 'wdk_tab_experimental'):?> class="active" <?php endif;?>><?php echo esc_html__('Experimental','wpdirectorykit' );?></label>
```

### ⚫ XSS — `application/views/wdk_settings/index.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/application/views/wdk_settings/index.php
+++ b/application/views/wdk_settings/index.php
@@ -40 +40 @@
+                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                 <label for="wdk_tab_mails" <?php if(wmvc_show_data('wdk_tabs',$_POST) == 'wdk_tab_mails'):?> class="active" <?php endif;?>><?php echo esc_html__('Emails','wpdirectorykit' );?></label>
```

### ⚫ XSS — `elementor-elements/views/wdk-listings-results.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/elementor-elements/views/wdk-listings-results.php
+++ b/elementor-elements/views/wdk-listings-results.php
@@ -62 +62 @@
+                                // FIX: esc_html( $item['key'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <option value="<?php echo esc_attr($item['key']);?>" <?php echo (wmvc_show_data('order_by', $_GET, '') == $item['key'])?'selected="selected"':''; ?>><?php echo esc_html__(wmvc_show_data('title', $item), 'wpdirectorykit');?></option>
```

### ⚫ XSS — `elementor-elements/views/wdk-listings-results.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/elementor-elements/views/wdk-listings-results.php
+++ b/elementor-elements/views/wdk-listings-results.php
@@ -65 +65 @@
+                            // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="post_id DESC" <?php echo !empty(wmvc_show_data('order_by', $_GET, '') =='post_id DESC')?'selected="selected"':''; ?>><?php echo esc_html__('Sort by: Latest', 'wpdirectorykit');?></option>
```

### ⚫ XSS — `elementor-elements/views/wdk-listings-results.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/elementor-elements/views/wdk-listings-results.php
+++ b/elementor-elements/views/wdk-listings-results.php
@@ -66 +66 @@
+                            // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="post_id ASC" <?php echo (wmvc_show_data('order_by', $_GET, '') =='post_id ASC')?'selected="selected"':''; ?>><?php echo esc_html__('Sort by: Oldest', 'wpdirectorykit');?></option>
```

### ⚫ XSS — `elementor-elements/views/wdk-listings-results.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/elementor-elements/views/wdk-listings-results.php
+++ b/elementor-elements/views/wdk-listings-results.php
@@ -67 +67 @@
+                            // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="post_title ASC" <?php echo !empty(wmvc_show_data('order_by', $_GET, '') =='post_title ASC')?'selected="selected"':''; ?>><?php echo esc_html__('Sort by: Title Asc', 'wpdirectorykit');?></option>
```

### ⚫ XSS — `elementor-elements/views/wdk-listings-results.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/elementor-elements/views/wdk-listings-results.php
+++ b/elementor-elements/views/wdk-listings-results.php
@@ -68 +68 @@
+                            // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="post_title DESC" <?php echo !empty(wmvc_show_data('order_by', $_GET, '') =='post_title DESC')?'selected="selected"':''; ?>><?php echo esc_html__('Sort by: Title Desc', 'wpdirectorykit');?></option>
```

### ⚫ XSS — `elementor-elements/views/wdk-map.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/elementor-elements/views/wdk-map.php
+++ b/elementor-elements/views/wdk-map.php
@@ -42 +42 @@
+            // FIX: esc_html( $_GET['rectangle_ne'] )   /* or esc_attr / wp_kses_post depending on context */
             <input name="rectangle_ne" type="hidden" class="wdk-hidden" value="<?php echo isset($_GET['rectangle_ne']) ? esc_attr(sanitize_text_field(wp_unslash($_GET['rectangle_ne']))) : '';?>"/>
```

### ⚫ XSS — `elementor-elements/views/wdk-map.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/elementor-elements/views/wdk-map.php
+++ b/elementor-elements/views/wdk-map.php
@@ -43 +43 @@
+            // FIX: esc_html( $_GET['rectangle_sw'] )   /* or esc_attr / wp_kses_post depending on context */
             <input name="rectangle_sw" type="hidden" class="wdk-hidden" value="<?php echo isset($_GET['rectangle_sw']) ? esc_attr(sanitize_text_field(wp_unslash($_GET['rectangle_sw']))) : '';?>"/>
```

### ⚫ XSS — `elementor-elements/views/wdk-map.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/elementor-elements/views/wdk-map.php
+++ b/elementor-elements/views/wdk-map.php
@@ -116 +116 @@
+                    // FIX: esc_html( $_GET['rectangle_ne'] )   /* or esc_attr / wp_kses_post depending on context */
                     var bounds = [[<?php echo isset($_GET['rectangle_ne']) ? esc_attr(sanitize_text_field(wp_unslash($_GET['rectangle_ne']))) : '';?>], [<?php echo isset($_GET['rectangle_sw']) ? esc_attr(sanitize_text_field(wp_unslash($_GET['rectangle_sw']))) : '';?>]];
```

---

```
======================================
Round Summary

Target:          wpdirectorykit
Version:         1.5.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 39
Root Cause:      <?php echo wdk_treefield_select_ajax ($field_key.'[]', 'category_m', $field_valu
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
