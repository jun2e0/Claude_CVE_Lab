# Vulnerability Scan Report — `social-contact-form` v2.15.7

- Generated: 2026-08-03 07:49:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c62d4891372aed1363399221471cc6b0f99c5a5aea181e475dac60b197f3cc2b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 15 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/addons/woocommerce/class-admin.php:215` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/addons/woocommerce/class-admin.php
+++ b/includes/addons/woocommerce/class-admin.php
@@ -215 +215 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('formychat_wc_shop', $settings);
```

### 🟠 OPTIONS_WRITE — `includes/addons/woocommerce/class-admin.php:265` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/addons/woocommerce/class-admin.php
+++ b/includes/addons/woocommerce/class-admin.php
@@ -265 +265 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('formychat_wc_product', $settings);
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-admin-rest.php:324` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -324 +324 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'formychat_recaptcha_enabled', ! empty($rc['enabled']) ? '1' : '' );
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-admin-rest.php:326` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -326 +326 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'formychat_recaptcha_site_key', sanitize_text_field($rc['site_key']) );
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-admin-rest.php:329` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -329 +329 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'formychat_recaptcha_version', sanitize_text_field($rc['version']) );
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-admin-rest.php:333` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -333 +333 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'formychat_recaptcha_secret_key', sanitize_text_field($rc['secret_key']) );
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-admin-rest.php:343` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -343 +343 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option( 'formychat_turnstile_enabled', ! empty($ts['enabled']) ? '1' : '' );
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-admin-rest.php:345` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -345 +345 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'formychat_turnstile_site_key', sanitize_text_field($ts['site_key']) );
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-admin-rest.php:348` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -348 +348 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option( 'formychat_turnstile_secret_key', sanitize_text_field($ts['secret_key']) );
```

### 🟠 PLUGIN_INSTALL — `includes/admin/class-admin-rest.php:550` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches activate_plugin with no sanitizer/guard on the path. Dataflow: PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -550 +550 @@
+            // FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
             $activated = activate_plugin($plugin['file']);
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-admin-rest.php:589` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -589 +589 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('formychat_country_code', $code);
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-admin-rest.php:1344` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -1344 +1344 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('formychat_custom_css', $custom_css);
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-integrations.php:506` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-integrations.php
+++ b/includes/admin/class-integrations.php
@@ -506 +506 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'formychat_integration_' . $integration_id, $enabled );
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-integrations.php:660` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-integrations.php
+++ b/includes/admin/class-integrations.php
@@ -660 +660 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'formychat_integration_' . $integration_id, true );
```

### 🟠 OPTIONS_WRITE — `includes/admin/class-integrations.php:809` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-integrations.php
+++ b/includes/admin/class-integrations.php
@@ -809 +809 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'formychat_integration_' . $integration_id, true );
```

### 🟢 PLUGIN_INSTALL — `includes/admin/class-admin-rest.php:529` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches install_plugin

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -529 +529 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $install = $upgrader->install($api->download_link);
```

### 🟢 OPTIONS_WRITE — `includes/admin/class-google-sheets-sync.php:110` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $settings)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-google-sheets-sync.php
+++ b/includes/admin/class-google-sheets-sync.php
@@ -110 +110 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option(self::OPTION_KEY, $settings);
```

### ⚪ XSS — `includes/forms/fluentform/class-fluentform-admin.php:345` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/fluentform/class-fluentform-admin.php
+++ b/includes/forms/fluentform/class-fluentform-admin.php
@@ -345 +345 @@
+                                // FIX: esc_html( $formychat_status )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="checkbox" name="formychat_status" value="<?php echo wp_validate_boolean($formychat_status) ? '1' : '0'; ?>" <?php checked($formychat_status, '1'); ?>>
```

### ⚪ XSS — `includes/forms/fluentform/class-fluentform-admin.php:414` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/fluentform/class-fluentform-admin.php
+++ b/includes/forms/fluentform/class-fluentform-admin.php
@@ -414 +414 @@
+                                // FIX: esc_html( $formychat_new_tab )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="checkbox" name="formychat_new_tab" value="<?php echo wp_validate_boolean($formychat_new_tab) ? '1' : '0'; ?>" <?php checked($formychat_new_tab, '1'); ?>>
```

### ⚪ XSS — `includes/forms/fluentform/class-fluentform-admin.php:424` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/fluentform/class-fluentform-admin.php
+++ b/includes/forms/fluentform/class-fluentform-admin.php
@@ -424 +424 @@
+                                // FIX: esc_html( $formychat_web_version )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="checkbox" name="formychat_web_version" value="<?php echo wp_validate_boolean($formychat_web_version) ? '1' : '0'; ?>" <?php checked($formychat_web_version, '1'); ?>>
```

## Cross-verified false positives

### ⚫ SQLI — `includes/admin/class-admin-rest.php:1289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-rest.php
+++ b/includes/admin/class-admin-rest.php
@@ -1289 +1289 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $form )   /* never interpolate raw */
             $form = $wpdb->get_results($wpdb->prepare("SELECT `key`, `label` FROM {$wpdb->prefix}nf3_fields WHERE parent_id = %d AND type != %s", $form_id, 'submit')); // db call ok; no-cache ok.
```

### ⚫ XSS — `includes/public/class-widget-form.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/class-widget-form.php
+++ b/includes/public/class-widget-form.php
@@ -237 +237 @@
+                // FIX: esc_html( $_GET['header'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo wp_kses_post(sanitize_text_field(wp_unslash($_GET['header'])));
```

### ⚫ XSS — `includes/public/class-widget-form.php:283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/class-widget-form.php
+++ b/includes/public/class-widget-form.php
@@ -283 +283 @@
+                // FIX: esc_html( $_GET['footer'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo wp_kses_post(sanitize_text_field(wp_unslash($_GET['footer'])));
```

---

```
======================================
Round Summary

Target:          social-contact-form
Version:         2.15.7
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      20  FalsePositives(x-verified): 3
Root Cause:      update_option('formychat_wc_shop', $settings);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
