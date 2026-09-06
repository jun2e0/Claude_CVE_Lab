# Vulnerability Scan Report — `contact-forms` v2.3.6

- Generated: 2026-09-06 22:35:22Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9ede6542c7c755b1729120e76c094ff50b12344a867abda885871fe1334925f9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 7 |
| 🔶 axis_review | 2 |
| 🧭 sweep_review | 1 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 38 |

> Knowledge base has 62 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `accua-forms.php:3778` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/accua-forms.php
+++ b/accua-forms.php
@@ -3778 +3778 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 readfile($filename);
```

### 🟡 SQLI — `admin/dashboard-page.php:645` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/dashboard-page.php
+++ b/admin/dashboard-page.php
@@ -645 +645 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data_last_submissions )   /* never interpolate raw */
 $data_last_submissions = $wpdb->get_results(
```

### 🟡 XSS — `admin/form-editor.php:421` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -421 +421 @@
+// FIX: esc_html( $form_fields_html )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $form_fields_html; ?>
```

### 🟡 SQLI — `admin/submissions-list-page.php:583` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/submissions-list-page.php
+++ b/admin/submissions-list-page.php
@@ -583 +583 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $data1 )   /* never interpolate raw */
 $data1 = $wpdb->get_results($query1, ARRAY_A);
```

### 🟡 SSRF — `classes/Validation/Cap.php:45` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Validation/Cap.php
+++ b/classes/Validation/Cap.php
@@ -45 +45 @@
+// FIX: wp_http_validate_url( $response_obj ) + host allowlist before the request
 $response_obj = wp_remote_post(
```

### 🟡 SSRF — `classes/Validation/Captcha2b.php:36` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Validation/Captcha2b.php
+++ b/classes/Validation/Captcha2b.php
@@ -36 +36 @@
+// FIX: wp_http_validate_url( $response_obj ) + host allowlist before the request
 $response_obj = wp_remote_post(
```

### 🟡 SSRF — `classes/Validation/Captcha3.php:68` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Validation/Captcha3.php
+++ b/classes/Validation/Captcha3.php
@@ -68 +68 @@
+// FIX: wp_http_validate_url( $response_obj ) + host allowlist before the request
 $response_obj = wp_remote_post(
```

### 🟡 SSRF — `classes/Validation/Turnstile.php:71` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Validation/Turnstile.php
+++ b/classes/Validation/Turnstile.php
@@ -71 +71 @@
+// FIX: wp_http_validate_url( $response_obj ) + host allowlist before the request
 $response_obj = wp_remote_post(
```

### 🟢 OPTIONS_WRITE — `accua-forms.php:1577` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/accua-forms.php
+++ b/accua-forms.php
@@ -1577 +1577 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('accua_forms_saved_forms', $forms_data);
```

### 🟢 OPTIONS_WRITE — `accua-forms.php:1715` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $fid); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/accua-forms.php
+++ b/accua-forms.php
@@ -1715 +1715 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $result = update_option( 'accua_forms_saved_forms', $forms_data );
```

### 🟢 XSS — `accua-forms.php:3729` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/accua-forms.php
+++ b/accua-forms.php
@@ -3729 +3729 @@
+// FIX: esc_html( $filename )   /* or esc_attr / wp_kses_post depending on context */
 die("<html><head><title>{$filename}</title><meta http-equiv='refresh' content='0;URL={$url}'></head><body><a href='{$url}'>{$filename}</a></body></html>");
```

### 🟢 HEADER_INJECTION — `accua-forms.php:3773` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/accua-forms.php
+++ b/accua-forms.php
@@ -3773 +3773 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header("Content-Length: ".filesize($filename));
```

### 🟢 XSS — `admin/fields-page.php:403` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/fields-page.php
+++ b/admin/fields-page.php
@@ -403 +403 @@
+// FIX: esc_html( $default_form_values['name'] )   /* or esc_attr / wp_kses_post depending on context */
 <div id="accua-field-preview-panel"<?php if ( trim( $default_form_values['name'] ) === '' ) { echo ' style="display:none"'; } ?>>
```

### 🟢 OPTIONS_WRITE — `admin/form-editor.php:140` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -140 +140 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('accua_forms_saved_forms', $forms_data);
```

### 🟢 OPTIONS_WRITE — `admin/form-editor.php:159` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -159 +159 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('accua_forms_saved_forms', $forms_data);
```

### 🟢 OPTIONS_WRITE — `admin/list-page.php:190` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/list-page.php
+++ b/admin/list-page.php
@@ -190 +190 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('accua_forms_trash_forms', $trash_data);
```

### 🟢 OPTIONS_WRITE — `admin/list-page.php:366` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/list-page.php
+++ b/admin/list-page.php
@@ -366 +366 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('accua_forms_trash_forms', $trash_data);
```

### 🟢 OPTIONS_WRITE — `contact-forms.php:256` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/contact-forms.php
+++ b/contact-forms.php
@@ -256 +256 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('accua_forms_saved_forms', $saved_forms);
```

### 🔵 XSS — `admin/form-editor.php:939` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -939 +939 @@
+          // FIX: esc_html( $form_data['submission_retention_override'] )   /* or esc_attr / wp_kses_post depending on context */
           <div id="accua_form_retention_fields" style="<?php echo empty( $form_data['submission_retention_override'] ) ? 'display:none;' : ''; ?>">
```

### 🔵 OPTIONS_WRITE — `admin/settings-page.php:231` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings-page.php
+++ b/admin/settings-page.php
@@ -231 +231 @@
+      // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
       update_option( ACCUA_FORMS_UNINSTALL_OPTION, empty( $post['delete_data_on_uninstall'] ) ? 0 : 1 );
```

### ⚪ PATH_TRAVERSAL — `AccuaForm.php:2236` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/AccuaForm.php
+++ b/AccuaForm.php
@@ -2236 +2236 @@
+      // FIX: sanitize_file_name( basename( $renamed ) ) + base-dir containment check
       @ $renamed = rename($file['dest_path'].$file['tmp_name'], $file['dest_path'].$newname);
```

### 🔶 FILE_UPLOAD — `AccuaForm.php:414` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in isValid (reach=AJAX-AUTH,AJAX-NOPRIV,FRONTEND,SHORTCODE) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `accua-form-api.php:123` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler accua_form_ajax_submit_handler is [NO-GUARD | HIGH+SENSITIVE] with guard=wp_ajax_accua_form_submit,wp_ajax_nopriv_accua_form_submit and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_accua_form_submit -> accua_form_ajax_submit_handler`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_accua_form_submit reaches accua_form_ajax_submit_handler() with NO authorization guard, and that path touches ajaxSubmit() -> wp_save() -> credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/form-editor.php:297` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -297 +297 @@
+    // FIX: esc_html( $form_data['title'] )   /* or esc_attr / wp_kses_post depending on context */
     <input id="title" type="text" autocomplete="off" value="<?php echo esc_attr($form_data['title']) ?>" size="30" name="post_title" placeholder="<?php esc_attr_e( 'Enter title here', 'contact-forms' ); ?>">
```

### ⚫ XSS — `admin/form-editor.php:445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -445 +445 @@
+				    // FIX: esc_html( $form_data['use_ajax'] )   /* or esc_attr / wp_kses_post depending on context */
 				    <p id="accua_form_use_ajax"><input id="accua_form_use_ajax_check" class="accua_form_value" type="checkbox" value="1" <?php if (!empty($form_data['use_ajax'])) {echo 'checked="checked" ';} ?>/><label for="accua_form_use_ajax_check"><?php esc_html_e( 'Do not reload the page on form submission', 'contact-forms' ); ?></label></p>
```

### ⚫ XSS — `admin/form-editor.php:449` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -449 +449 @@
+					  // FIX: esc_html( $form_overrided_data['layout'] )   /* or esc_attr / wp_kses_post depending on context */
 					  <option value="sidebyside" <?php selected( isset( $form_overrided_data['layout'] ) && 'sidebyside' === $form_data['layout'] ); ?>><?php echo esc_html( accua_forms_get_layout_label( 'sidebyside' ) ); ?></option>
```

### ⚫ XSS — `admin/form-editor.php:450` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -450 +450 @@
+					  // FIX: esc_html( $form_overrided_data['layout'] )   /* or esc_attr / wp_kses_post depending on context */
 					  <option value="toplabel" <?php selected( isset( $form_overrided_data['layout'] ) && 'toplabel' === $form_data['layout'] ); ?>><?php echo esc_html( accua_forms_get_layout_label( 'toplabel' ) ); ?></option>
```

### ⚫ XSS — `admin/form-editor.php:451` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -451 +451 @@
+					  // FIX: esc_html( $form_overrided_data['layout'] )   /* or esc_attr / wp_kses_post depending on context */
 					  <option value="inlinelabel" <?php selected( isset( $form_overrided_data['layout'] ) && 'inlinelabel' === $form_data['layout'] ); ?>><?php echo esc_html( accua_forms_get_layout_label( 'inlinelabel' ) ); ?></option>
```

### ⚫ XSS — `admin/form-editor.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -463 +463 @@
+					    // FIX: esc_html( $form_data['style_margin'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_margin']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_margin']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:474` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -474 +474 @@
+					    // FIX: esc_html( $form_data['style_padding'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_padding']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_padding']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -485 +485 @@
+					    // FIX: esc_html( $form_data['style_background_color'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_background_color']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_background_color']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:496` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -496 +496 @@
+					    // FIX: esc_html( $form_data['style_border_color'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_border_color']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_border_color']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:507` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -507 +507 @@
+					    // FIX: esc_html( $form_data['style_border_width'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_border_width']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_border_width']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:518` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -518 +518 @@
+					    // FIX: esc_html( $form_data['style_border_radius'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_border_radius']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_border_radius']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -529 +529 @@
+					    // FIX: esc_html( $form_data['style_color'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_color']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_color']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -540 +540 @@
+					    // FIX: esc_html( $form_data['style_font_size'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_font_size']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_font_size']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:556` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -556 +556 @@
+					    // FIX: esc_html( $form_data['style_field_spacing'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_field_spacing']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_field_spacing']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:567` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -567 +567 @@
+					    // FIX: esc_html( $form_data['style_field_padding'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_field_padding']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_field_padding']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:578` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -578 +578 @@
+					    // FIX: esc_html( $form_data['style_field_background_color'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_field_background_color']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_field_background_color']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:589` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -589 +589 @@
+					    // FIX: esc_html( $form_data['style_field_border_color'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_field_border_color']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_field_border_color']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:600` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -600 +600 @@
+					    // FIX: esc_html( $form_data['style_field_border_width'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_field_border_width']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_field_border_width']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:611` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -611 +611 @@
+					    // FIX: esc_html( $form_data['style_field_border_radius'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_field_border_radius']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_field_border_radius']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:622` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -622 +622 @@
+					    // FIX: esc_html( $form_data['style_field_color'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_field_color']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_field_color']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:635` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -635 +635 @@
+					    // FIX: esc_html( $form_data['style_submit_padding'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_submit_padding']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_submit_padding']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:646` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -646 +646 @@
+					    // FIX: esc_html( $form_data['style_submit_background_color'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_submit_background_color']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_submit_background_color']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:657` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -657 +657 @@
+					    // FIX: esc_html( $form_data['style_submit_color'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_submit_color']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_submit_color']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:668` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -668 +668 @@
+					    // FIX: esc_html( $form_data['style_submit_font_size'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_submit_font_size']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_submit_font_size']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -679 +679 @@
+					    // FIX: esc_html( $form_data['style_submit_border_color'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_submit_border_color']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_submit_border_color']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:690` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -690 +690 @@
+					    // FIX: esc_html( $form_data['style_submit_border_width'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_submit_border_width']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_submit_border_width']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:701` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -701 +701 @@
+					    // FIX: esc_html( $form_data['style_submit_border_radius'] )   /* or esc_attr / wp_kses_post depending on context */
 					    <input class="accua_form_value" type="text" value="<?php echo esc_attr($form_data['style_submit_border_radius']) ?>" placeholder="<?php echo esc_attr($default_form_data['style_submit_border_radius']); ?>" />
```

### ⚫ XSS — `admin/form-editor.php:721` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -721 +721 @@
+                  // FIX: esc_html( $form_data['gads_conversion_tracking_code'] )   /* or esc_attr / wp_kses_post depending on context */
                   value="<?php echo esc_attr($form_data['gads_conversion_tracking_code'] ?? ''); ?>"
```

### ⚫ XSS — `admin/form-editor.php:808` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -808 +808 @@
+                // FIX: esc_html( $form_data['admin_emails_to'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="accua_form_value regular-text" type="text" value="<?php echo esc_attr($form_data['admin_emails_to']) ?>" <?php if (!isset($form_overrided_data['admin_emails_to'])) echo 'disabled'; ?> />
```

### ⚫ XSS — `admin/form-editor.php:816` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -816 +816 @@
+                // FIX: esc_html( $form_data['emails_bcc'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="accua_form_value regular-text" type="text" value="<?php echo esc_attr($form_data['emails_bcc']) ?>" <?php if (!isset($form_overrided_data['emails_bcc'])) echo 'disabled'; ?> />
```

### ⚫ XSS — `admin/form-editor.php:826` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -826 +826 @@
+                // FIX: esc_html( $form_data['admin_emails_subject'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="accua_form_value regular-text" type="text" value="<?php echo esc_attr($form_data['admin_emails_subject']) ?>" <?php if (!isset($form_overrided_data['admin_emails_subject'])) echo 'disabled'; ?> />
```

### ⚫ XSS — `admin/form-editor.php:856` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -856 +856 @@
+                // FIX: esc_html( $form_data['emails_from_name'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="accua_form_value regular-text" type="text" value="<?php echo esc_attr($form_data['emails_from_name']) ?>" <?php if (!isset($form_overrided_data['emails_from_name'])) echo 'disabled'; ?> />
```

### ⚫ XSS — `admin/form-editor.php:864` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -864 +864 @@
+                // FIX: esc_html( $form_data['emails_from'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="accua_form_value regular-text" type="text" value="<?php echo esc_attr($form_data['emails_from']) ?>" <?php if (!isset($form_overrided_data['emails_from'])) echo 'disabled'; ?> />
```

### ⚫ XSS — `admin/form-editor.php:872` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -872 +872 @@
+                // FIX: esc_html( $form_data['confirmation_emails_subject'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input class="accua_form_value regular-text" type="text" value="<?php echo esc_attr($form_data['confirmation_emails_subject']) ?>" <?php if (!isset($form_overrided_data['confirmation_emails_subject'])) echo 'disabled'; ?> />
```

### ⚫ XSS — `admin/form-editor.php:944` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/form-editor.php
+++ b/admin/form-editor.php
@@ -944 +944 @@
+                  // FIX: esc_html( $form_data['submission_retention_value'] )   /* or esc_attr / wp_kses_post depending on context */
                   <input type="number" id="submission_retention_value" name="submission_retention_value" min="0" step="1" value="<?php echo esc_attr( $form_data['submission_retention_value'] ); ?>" style="width: 80px;" />
```

### ⚫ XSS — `admin/list-page.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/list-page.php
+++ b/admin/list-page.php
@@ -388 +388 @@
+          // FIX: esc_html( $_GET['del'] )   /* or esc_attr / wp_kses_post depending on context */
           <a <?php if (!isset($_GET['del']) || ($_GET['del'] != 1)) { echo " class='current' "; } ?> href="<?php echo esc_url($nonced_url) ?>">
```

### ⚫ XSS — `admin/list-page.php:393` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/list-page.php
+++ b/admin/list-page.php
@@ -393 +393 @@
+          // FIX: esc_html( $_GET['del'] )   /* or esc_attr / wp_kses_post depending on context */
           <a <?php if (isset($_GET['del']) && ($_GET['del'] == 1)) { echo " class='current' "; } ?> href="<?php echo esc_url($nonced_url) ?>">
```

### ⚫ XSS — `admin/list-page.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/list-page.php
+++ b/admin/list-page.php
@@ -399 +399 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr( isset( $_REQUEST['page'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['page'] ) ) : '' ); ?>" />
```

---

```
======================================
Round Summary

Target:          contact-forms
Version:         2.3.6
Finding:         lfi via readfile
Status:          likely_true_positive
Candidates:      24  FalsePositives(x-verified): 38
Root Cause:      readfile($filename);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
