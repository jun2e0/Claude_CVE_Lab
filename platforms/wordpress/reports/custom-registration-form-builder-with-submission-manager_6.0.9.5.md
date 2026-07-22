# Vulnerability Scan Report — `custom-registration-form-builder-with-submission-manager` v6.0.9.5

- Generated: 2026-07-22 07:07:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ce5a5bc909873b2790b36a4bfc5e3e99d12c1d42b6a82fb1951754f0795deba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 16 |
| ⚫ likely_false_positive | 43 |

## Findings (candidates / confirmed)

### 🟡 XSS — `public/controllers/class_rm_login_controller.php:222` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/controllers/class_rm_login_controller.php
+++ b/public/controllers/class_rm_login_controller.php
@@ -222 +222 @@
+// FIX: esc_html( $recaptcha_response )   /* or esc_attr / wp_kses_post depending on context */
 echo $recaptcha_response->error;
```

### 🟡 DESERIALIZE — `services/class_rm_paypal_service.php:198` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/services/class_rm_paypal_service.php
+++ b/services/class_rm_paypal_service.php
@@ -198 +198 @@
+// FIX: json_decode($exdata) OR unserialize($exdata, ['allowed_classes' => false])
 $exdata = maybe_unserialize($log->ex_data);
```

### 🟢 DESERIALIZE — `includes/class_rm_dbmanager.php:2967` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $form_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class_rm_dbmanager.php
+++ b/includes/class_rm_dbmanager.php
@@ -2967 +2967 @@
+// FIX: json_decode($published_pages) OR unserialize($published_pages, ['allowed_classes' => false])
 $published_pages = maybe_unserialize($wpdb->get_var($wpdb->prepare("SELECT published_pages FROM $table_name WHERE form_id = %d", $form_id)));
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -38 +38 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_type'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="" <?php echo (isset($_REQUEST['rm_login_type']) && $_REQUEST['rm_login_type']=='')?'selected':'' ?>><?php _e('Any','custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:39` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -39 +39 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_type'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="normal" <?php echo (isset($_REQUEST['rm_login_type']) && $_REQUEST['rm_login_type']=='normal')?'selected':'' ?>><?php _e('Normal', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:40` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -40 +40 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_type'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="otp" <?php echo (isset($_REQUEST['rm_login_type']) && $_REQUEST['rm_login_type']=='otp')?'selected':'' ?>><?php _e('OTP', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:41` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -41 +41 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_type'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="social" <?php echo (isset($_REQUEST['rm_login_type']) && $_REQUEST['rm_login_type']=='social')?'selected':'' ?>><?php _e('Social', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:47` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -47 +47 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_result'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="" <?php echo (isset($_REQUEST['rm_login_result']) && $_REQUEST['rm_login_result']=='')?'selected':'' ?>><?php _e('Any', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:48` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -48 +48 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_result'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="success" <?php echo (isset($_REQUEST['rm_login_result']) && $_REQUEST['rm_login_result']=='success')?'selected':'' ?>><?php _e('Success', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:49` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -49 +49 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_result'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="failure" <?php echo (isset($_REQUEST['rm_login_result']) && $_REQUEST['rm_login_result']=='failure')?'selected':'' ?>><?php _e('Failure (All)', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:50` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -50 +50 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_result'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="incorrect_username" <?php echo (isset($_REQUEST['rm_login_result']) && $_REQUEST['rm_login_result']=='incorrect_username')?'selected':'' ?>><?php _e('Incorrect Username', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:51` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -51 +51 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_result'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="incorrect_password" <?php echo (isset($_REQUEST['rm_login_result']) && $_REQUEST['rm_login_result']=='incorrect_password')?'selected':'' ?>><?php _e('Incorrect Password', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -52 +52 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_result'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="incorrect_reCAPCTCHA" <?php echo (isset($_REQUEST['rm_login_result']) && $_REQUEST['rm_login_result']=='incorrect_reCAPCTCHA')?'selected':'' ?>><?php _e('Incorrect reCaptcha', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -53 +53 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_result'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="incorrect_otp" <?php echo (isset($_REQUEST['rm_login_result']) && $_REQUEST['rm_login_result']=='incorrect_otp')?'selected':'' ?>><?php _e('Incorrect OTP', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:54` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -54 +54 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_result'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="expired_otp" <?php echo (isset($_REQUEST['rm_login_result']) && $_REQUEST['rm_login_result']=='expired_otp')?'selected':'' ?>><?php _e('Expired OTP', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ XSS — `admin/views/template_rm_login_advanced.php:55` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -55 +55 @@
+                    // FIX: esc_html( $_REQUEST['rm_login_result'] )   /* or esc_attr / wp_kses_post depending on context */
                     <option value="social_authentication_failure" <?php echo (isset($_REQUEST['rm_login_result']) && $_REQUEST['rm_login_result']=='social_authentication_failure')?'selected':'' ?>><?php _e('Social Authentication Failure', 'custom-registration-form-builder-with-submission-manager'); ?></option>
```

### ⚪ HEADER_INJECTION — `external/AWeber/get_access_token_redirect.php:30` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/external/AWeber/get_access_token_redirect.php
+++ b/external/AWeber/get_access_token_redirect.php
@@ -30 +30 @@
+        // FIX: strip CR/LF and sanitize before header( $consumerKey )
         setcookie('consumerKey', $consumerKey);
```

### ⚪ HEADER_INJECTION — `external/AWeber/get_access_token_redirect.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/external/AWeber/get_access_token_redirect.php
+++ b/external/AWeber/get_access_token_redirect.php
@@ -31 +31 @@
+        // FIX: strip CR/LF and sanitize before header( $consumerSecret )
         setcookie('consumerSecret', $consumerSecret);
```

### ⚪ HEADER_INJECTION — `external/AWeber/get_access_token_redirect.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/external/AWeber/get_access_token_redirect.php
+++ b/external/AWeber/get_access_token_redirect.php
@@ -33 +33 @@
+        // FIX: strip CR/LF and sanitize before header( $callbackUrl )
         setcookie('callbackUrl', $callbackUrl);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class_registration_magic.php:175` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rm_activate_user`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'rm_activate_user' -> RM_Utilities() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class_registration_magic.php:688` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rm_get_state`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'rm_get_state' -> RM_Utilities() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class_registration_magic.php:691` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rm_js_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'rm_js_data' -> RM_Utilities() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class_rm_utilities.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class_rm_utilities.php
+++ b/includes/class_rm_utilities.php
@@ -67 +67 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
                 wp_redirect($_SERVER['HTTP_REFERER']);
```

### ⚫ SSRF — `services/class_rm_user_services.php:889` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/services/class_rm_user_services.php
+++ b/services/class_rm_user_services.php
@@ -889 +889 @@
+                // FIX: wp_http_validate_url( $response ) + host allowlist before the request
                 $response = wp_remote_get('https://graph.instagram.com/v12.0/me?fields=id,username&access_token='.sanitize_text_field($_POST['token']));
```

### ⚫ DESERIALIZE — `services/class_rm_paypal_service.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/services/class_rm_paypal_service.php
+++ b/services/class_rm_paypal_service.php
@@ -389 +389 @@
+// FIX: json_decode($exdata) OR unserialize($exdata, ['allowed_classes' => false])
 $exdata = maybe_unserialize($log->ex_data);
```

### ⚫ SSRF — `services/class_rm_user_services.php:877` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/services/class_rm_user_services.php
+++ b/services/class_rm_user_services.php
@@ -877 +877 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get('https://graph.facebook.com/v2.12/me?fields=email&access_token='.$accessToken);
```

### ⚫ FILE_UPLOAD — `admin/class_rm_admin.php:1891` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -1891 +1891 @@
+               // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                $status= move_uploaded_file(sanitize_text_field($_FILES['file']['tmp_name']['0']), $name);
```

### ⚫ FILE_UPLOAD — `admin/class_rm_admin.php:1895` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -1895 +1895 @@
-               $status= move_uploaded_file(sanitize_text_field($_FILES['file']['tmp_name']), $name);    
+               // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
+               $status= move_uploaded_file(sanitize_text_field($_FILES['file']['tmp_name']), $name);
```

### ⚫ FILE_UPLOAD — `admin/controllers/class_rm_form_controller.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/controllers/class_rm_form_controller.php
+++ b/admin/controllers/class_rm_form_controller.php
@@ -336 +336 @@
+                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                     $status= move_uploaded_file(sanitize_text_field($_FILES['Forms']['tmp_name']['0']), $name);
```

### ⚫ FILE_UPLOAD — `admin/controllers/class_rm_form_controller.php:338` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/controllers/class_rm_form_controller.php
+++ b/admin/controllers/class_rm_form_controller.php
@@ -338 +338 @@
+                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                     $status= move_uploaded_file(sanitize_text_field($_FILES['Forms']['tmp_name']), $name);
```

### ⚫ LFI — `admin/controllers/class_rm_form_settings_controller.php:407` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/controllers/class_rm_form_settings_controller.php
+++ b/admin/controllers/class_rm_form_settings_controller.php
@@ -407 +407 @@
+                    // FIX: use an allowlist; validate_file($postdata) and restrict to a known base dir
                     $postdata = file_get_contents("php://input");
```

### ⚫ LFI — `admin/controllers/class_rm_login_manage_controller.php:147` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/controllers/class_rm_login_manage_controller.php
+++ b/admin/controllers/class_rm_login_manage_controller.php
@@ -147 +147 @@
+                    // FIX: use an allowlist; validate_file($postdata) and restrict to a known base dir
                     $postdata = file_get_contents("php://input");
```

### ⚫ XSS — `admin/class_rm_admin.php:1875` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -1875 +1875 @@
+                // FIX: esc_html( $service )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_html($service->update_custom_statuses($_REQUEST['status_index'],$_REQUEST['submission_id'],$_REQUEST['form_id'],$_REQUEST['action_type']));
```

### ⚫ XSS — `admin/class_rm_admin.php:2099` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2099 +2099 @@
+                // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                 <a type="button" class="notice-dismiss rm-text-decoration-none" href="<?php echo esc_url($query_string).'rm_disable_premium_notice=1' ?>"><span class="screen-reader-text">Dismiss this notice.</span></a>
```

### ⚫ XSS — `admin/class_rm_admin.php:2199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2199 +2199 @@
+                // FIX: esc_html( $renew_link )   /* or esc_attr / wp_kses_post depending on context */
                 <p><?php printf(__( 'You have invalid or expired license keys for RegistrationMagic. You can renew license at %s discount for a limited time!<br/> <a href="%s" class="button action rm-mt-2">Activate License </a> <a href="%s" target="_blank" class="button action button-primary rm-mt-2">Renew License </a>','custom-registration-form-builder-with-submission-manager'),'50%',esc_url( admin_url('admin.php?page=rm_licensing') ),esc_url($renew_link)); ?> <a class="rm_dismiss rm_renewal_notice_dismiss" href="<?php echo esc_url($query_string).'rm_disable_renewal_notice=1' ?>"><span class="material-icons"> close </span></a></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2199 +2199 @@
+                // FIX: esc_html( $renew_link )   /* or esc_attr / wp_kses_post depending on context */
                 <p><?php printf(__( 'You have invalid or expired license keys for RegistrationMagic. You can renew license at %s discount for a limited time!<br/> <a href="%s" class="button action rm-mt-2">Activate License </a> <a href="%s" target="_blank" class="button action button-primary rm-mt-2">Renew License </a>','custom-registration-form-builder-with-submission-manager'),'50%',esc_url( admin_url('admin.php?page=rm_licensing') ),esc_url($renew_link)); ?> <a class="rm_dismiss rm_renewal_notice_dismiss" href="<?php echo esc_url($query_string).'rm_disable_renewal_notice=1' ?>"><span class="material-icons"> close </span></a></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2211 +2211 @@
+                        // FIX: esc_html( $renew_link )   /* or esc_attr / wp_kses_post depending on context */
                         <p><?php printf(__( 'You have invalid or expired license keys for RegistrationMagic. You can renew license at %s discount for a limited time! <a href="%s" class="button action">Activate License </a> <a href="%s" target="_blank" class="button action">Renew License </a>','custom-registration-form-builder-with-submission-manager'),'50%',esc_url( admin_url('admin.php?page=rm_licensing') ),esc_url($renew_link)); ?> <a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_renewal_notice=1' ?>"><?php esc_html_e('Dismiss','custom-registration-form-builder-with-submission-manager'); ?></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2211 +2211 @@
+                        // FIX: esc_html( $renew_link )   /* or esc_attr / wp_kses_post depending on context */
                         <p><?php printf(__( 'You have invalid or expired license keys for RegistrationMagic. You can renew license at %s discount for a limited time! <a href="%s" class="button action">Activate License </a> <a href="%s" target="_blank" class="button action">Renew License </a>','custom-registration-form-builder-with-submission-manager'),'50%',esc_url( admin_url('admin.php?page=rm_licensing') ),esc_url($renew_link)); ?> <a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_renewal_notice=1' ?>"><?php esc_html_e('Dismiss','custom-registration-form-builder-with-submission-manager'); ?></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2222 +2222 @@
+                        // FIX: esc_html( $renew_link )   /* or esc_attr / wp_kses_post depending on context */
                         <p><?php printf(__( "Your license key for RegistrationMagic has expired and it's no longer receiving updates. Renew now at %s discount for a limited time! <a href='%s' class='button action' target='_blank'>Renew License </a>",'custom-registration-form-builder-with-submission-manager'),'50%',esc_url($renew_link)); ?> <a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_renewal_notice=1' ?>"><?php esc_html_e('Dismiss','custom-registration-form-builder-with-submission-manager'); ?></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2222 +2222 @@
+                        // FIX: esc_html( $renew_link )   /* or esc_attr / wp_kses_post depending on context */
                         <p><?php printf(__( "Your license key for RegistrationMagic has expired and it's no longer receiving updates. Renew now at %s discount for a limited time! <a href='%s' class='button action' target='_blank'>Renew License </a>",'custom-registration-form-builder-with-submission-manager'),'50%',esc_url($renew_link)); ?> <a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_renewal_notice=1' ?>"><?php esc_html_e('Dismiss','custom-registration-form-builder-with-submission-manager'); ?></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2316 +2316 @@
+                // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                 <a type="button" class="notice-dismiss rm-text-decoration-none" href="<?php echo esc_url($query_string).'rm_disable_ep_notice=1' ?>"><span class="screen-reader-text">Dismiss this notice.</span></a>
```

### ⚫ XSS — `admin/class_rm_admin.php:2333` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2333 +2333 @@
+                // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                 <a type="button" class="notice-dismiss rm-text-decoration-none" href="<?php echo esc_url($query_string).'rm_disable_pg_notice=1' ?>"><span class="screen-reader-text">Dismiss this notice.</span></a>
```

### ⚫ XSS — `admin/class_rm_admin.php:2350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2350 +2350 @@
+                // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                 <a type="button" class="notice-dismiss rm-text-decoration-none" href="<?php echo esc_url($query_string).'rm_disable_premium_notice=1' ?>"><span class="screen-reader-text">Dismiss this notice.</span></a>
```

### ⚫ XSS — `admin/class_rm_admin.php:2363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2363 +2363 @@
+                    // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                     <a type="button" class="notice-dismiss rm-text-decoration-none" href="<?php echo esc_url($query_string).'rm_disable_upgrade_notice=1' ?>"><span class="screen-reader-text">Dismiss this notice.</span></a>
```

### ⚫ XSS — `admin/class_rm_admin.php:2507` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2507 +2507 @@
+                // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                 <p><?php printf(__( 'It seems you are using now obsolete version of PHP. Please note that RegistrationMagic works best with PHP 5.6 or later versions. You may want to upgrade to avoid any potential issues. This is one time warning check and message may not display again once dismissed.','custom-registration-form-builder-with-submission-manager')); ?> <a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_php_notice=1' ?>"><img src="<?php echo esc_url(RM_IMG_URL. '/close-rm.png'); ?>"></a></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2507` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2507 +2507 @@
+                // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                 <p><?php printf(__( 'It seems you are using now obsolete version of PHP. Please note that RegistrationMagic works best with PHP 5.6 or later versions. You may want to upgrade to avoid any potential issues. This is one time warning check and message may not display again once dismissed.','custom-registration-form-builder-with-submission-manager')); ?> <a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_php_notice=1' ?>"><img src="<?php echo esc_url(RM_IMG_URL. '/close-rm.png'); ?>"></a></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2524` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2524 +2524 @@
+                    // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                     <a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_ep_notice=1'; ?>"><?php _e('Dismiss', 'custom-registration-form-builder-with-submission-manager'); ?></a>
```

### ⚫ XSS — `admin/class_rm_admin.php:2533` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2533 +2533 @@
+                // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                 <p><?php printf(__( 'Using Easy Digital Downloads? <a target="__blank" href="%s">Learn how to</a> create intelligent support forms for your products using RegistrationMagic which display customer order history and details with the form submission.','custom-registration-form-builder-with-submission-manager'),'https://registrationmagic.com/create-super-intelligent-forms-wordpress/'); ?><a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_edd_notice=1' ?>"><?php _e('Dismiss','custom-registration-form-builder-with-submission-manager'); ?></a></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2533` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2533 +2533 @@
+                // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                 <p><?php printf(__( 'Using Easy Digital Downloads? <a target="__blank" href="%s">Learn how to</a> create intelligent support forms for your products using RegistrationMagic which display customer order history and details with the form submission.','custom-registration-form-builder-with-submission-manager'),'https://registrationmagic.com/create-super-intelligent-forms-wordpress/'); ?><a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_edd_notice=1' ?>"><?php _e('Dismiss','custom-registration-form-builder-with-submission-manager'); ?></a></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2543` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2543 +2543 @@
+                // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                 <p><?php printf(__( 'Using WooCommerce? <a target="__blank" href="%s">Learn how to</a> create intelligent contact forms for your products using RegistrationMagic which display customer order history with the form submission.','custom-registration-form-builder-with-submission-manager'),'https://registrationmagic.com/create-super-intelligent-forms-wordpress/'); ?> <a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_wc_notice=1' ?>"><?php _e('Dismiss','custom-registration-form-builder-with-submission-manager'); ?></a></p>
```

### ⚫ XSS — `admin/class_rm_admin.php:2543` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class_rm_admin.php
+++ b/admin/class_rm_admin.php
@@ -2543 +2543 @@
+                // FIX: esc_html( $query_string )   /* or esc_attr / wp_kses_post depending on context */
                 <p><?php printf(__( 'Using WooCommerce? <a target="__blank" href="%s">Learn how to</a> create intelligent contact forms for your products using RegistrationMagic which display customer order history with the form submission.','custom-registration-form-builder-with-submission-manager'),'https://registrationmagic.com/create-super-intelligent-forms-wordpress/'); ?> <a class="rm_dismiss" href="<?php echo esc_url($query_string).'rm_disable_wc_notice=1' ?>"><?php _e('Dismiss','custom-registration-form-builder-with-submission-manager'); ?></a></p>
```

### ⚫ XSS — `admin/views/template_rm_form_manager.php:599` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_form_manager.php
+++ b/admin/views/template_rm_form_manager.php
@@ -599 +599 @@
+    // FIX: esc_html( $new_form_pop_up_style )   /* or esc_attr / wp_kses_post depending on context */
     <div id="rm_add_new_form_popup" class="rm-modal-view" <?php echo wp_kses_post((string)$new_form_pop_up_style);?>>
```

### ⚫ XSS — `admin/views/template_rm_form_manager.php:630` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_form_manager.php
+++ b/admin/views/template_rm_form_manager.php
@@ -630 +630 @@
+    // FIX: esc_html( $new_form_pop_up_style )   /* or esc_attr / wp_kses_post depending on context */
     <div id="rm_add_new_form_popup" class="rm-modal-view" <?php echo wp_kses_post($new_form_pop_up_style);?>>
```

### ⚫ XSS — `admin/views/template_rm_form_manager.php:666` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_form_manager.php
+++ b/admin/views/template_rm_form_manager.php
@@ -666 +666 @@
+    // FIX: esc_html( $new_form_pop_up_style )   /* or esc_attr / wp_kses_post depending on context */
     <div id="rm_add_new_form_popup_template" class="rm-modal-view" <?php echo wp_kses_post((string)$new_form_pop_up_style);?>>
```

### ⚫ XSS — `admin/views/template_rm_form_manager_old.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_form_manager_old.php
+++ b/admin/views/template_rm_form_manager_old.php
@@ -476 +476 @@
+   // FIX: esc_html( $new_form_pop_up_style )   /* or esc_attr / wp_kses_post depending on context */
    <div id="rm_add_new_form_popup" class="rm-modal-view rm-create-from-card" <?php echo wp_kses_post($new_form_pop_up_style);?>>
```

### ⚫ XSS — `admin/views/template_rm_form_manager_old.php:508` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_form_manager_old.php
+++ b/admin/views/template_rm_form_manager_old.php
@@ -508 +508 @@
+    // FIX: esc_html( $new_form_pop_up_style )   /* or esc_attr / wp_kses_post depending on context */
     <div id="rm_add_new_form_popup_template" class="rm-modal-view" <?php echo wp_kses_post((string)$new_form_pop_up_style);?>>
```

### ⚫ XSS — `admin/views/template_rm_form_view_sett.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_form_view_sett.php
+++ b/admin/views/template_rm_form_view_sett.php
@@ -101 +101 @@
+                // FIX: esc_html( $_GET['rdrto'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a value="&amp;#8592; &amp;nbsp; Cancel" href="?page=<?php esc_html_e($_GET['rdrto']); ?>&amp;rm_form_id=<?php echo esc_attr($data->model->form_id); ?>" id="form_sett_post_sub-element-18">← &nbsp; <?php _e('Cancel', 'custom-registration-form-builder-with-submission-manager') ?></a>
```

### ⚫ XSS — `admin/views/template_rm_login_advanced.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_login_advanced.php
+++ b/admin/views/template_rm_login_advanced.php
@@ -59 +59 @@
-                <label><?php _e('Global Expression: ', 'custom-registration-form-builder-with-submission-manager'); ?></label><input type="text" name="rm_search_value" value="<?php echo (isset($_REQUEST['rm_search_value']) && $_REQUEST['rm_search_value']!='')?esc_attr($_REQUEST['rm_search_value']):'' ?>" placeholder="<?php _e('username, first name, last name, IP', 'custom-registration-form-builder-with-submission-manager'); ?>" /> &nbsp; 
+                // FIX: esc_html( $_REQUEST['rm_search_value'] )   /* or esc_attr / wp_kses_post depending on context */
+                <label><?php _e('Global Expression: ', 'custom-registration-form-builder-with-submission-manager'); ?></label><input type="text" name="rm_search_value" value="<?php echo (isset($_REQUEST['rm_search_value']) && $_REQUEST['rm_search_value']!='')?esc_attr($_REQUEST['rm_search_value']):'' ?>" placeholder="<?php _e('username, first name, last name, IP', 'custom-registration-form-builder-with-submission-manager'); ?>" /> &nbsp;
```

### ⚫ XSS — `admin/views/template_rm_submissions_manager.php:785` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_submissions_manager.php
+++ b/admin/views/template_rm_submissions_manager.php
@@ -785 +785 @@
+                        // FIX: esc_html( $criteria[1] )   /* or esc_attr / wp_kses_post depending on context */
                         <div class="rm-saved-filter-action rm-mt-2 rm-text-end"><button class="button" onclick="add_filter('<?php echo esc_attr($criteria[1][0]); ?>');">Save </button></div>
```

### ⚫ XSS — `admin/views/template_rm_user_manager.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_user_manager.php
+++ b/admin/views/template_rm_user_manager.php
@@ -130 +130 @@
+                    // FIX: esc_html( $_GET['rm_sort'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="rm_sort" value="<?php echo isset($_GET['rm_sort']) && in_array($_GET['rm_sort'], array('latest','oldest','0toz','zto0')) ? sanitize_text_field($_GET['rm_sort']) : 'latest';?>"/>
```

### ⚫ XSS — `admin/views/template_rm_user_view.php:467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/template_rm_user_view.php
+++ b/admin/views/template_rm_user_view.php
@@ -467 +467 @@
+        // FIX: esc_html( $_GET['section_id'] )   /* or esc_attr / wp_kses_post depending on context */
         jQuery('#<?php echo esc_html($_GET['section_id']); ?>').click();
```

### ⚫ XSS — `external/PFBC/Form.php:554` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/external/PFBC/Form.php
+++ b/external/PFBC/Form.php
@@ -554 +554 @@
+                    // FIX: esc_html( $handle_key )   /* or esc_attr / wp_kses_post depending on context */
                     echo wp_kses_post((string)RM_Utilities::localize_script($handle_key,$data['name'],$data['value']));
```

### ⚫ XSS — `external/PayPal/paypal.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/external/PayPal/paypal.php
+++ b/external/PayPal/paypal.php
@@ -90 +90 @@
+		// FIX: esc_html( $paypal_url )   /* or esc_attr / wp_kses_post depending on context */
 		echo "action='".esc_url($paypal_url)."'>\n";
```

### ⚫ XSS — `public/class_rm_public.php:299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class_rm_public.php
+++ b/public/class_rm_public.php
@@ -299 +299 @@
+                // FIX: esc_html( $_POST['rm_form_sub_id'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<style>#'.sanitize_text_field($_POST['rm_form_sub_id']).'{display:block;}</style>';
```

### ⚫ XSS — `public/class_rm_public.php:300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class_rm_public.php
+++ b/public/class_rm_public.php
@@ -300 +300 @@
+                // FIX: esc_html( $_POST['rm_form_sub_id'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<style>#'.str_replace('rm_login_form_','rm_otp_form_',sanitize_text_field($_POST['rm_form_sub_id'])).'{display:block;}</style>';
```

---

```
======================================
Round Summary

Target:          custom-registration-form-builder-with-submission-manager
Version:         6.0.9.5
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      22  FalsePositives(x-verified): 43
Root Cause:      echo $recaptcha_response->error;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
