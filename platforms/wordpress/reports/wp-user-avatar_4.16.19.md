# Vulnerability Scan Report — `wp-user-avatar` v4.16.19

- Generated: 2026-07-30 01:27:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7eb792ce7538578250682d911161f531dfcc66b1c7f6f385f6ced64a7ca15f50`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 10 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 16 |
| ⚫ likely_false_positive | 26 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:374` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -374 +374 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $file       = wp_handle_upload($_FILES['wpua-file'], array('test_form' => false));
```

### 🟠 FILE_UPLOAD — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:415` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_attachment with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -415 +415 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $attachment_id = wp_insert_attachment($attachment, $file);
```

### 🟠 XSS — `src/Admin/SettingsPages/Forms.php:113` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Forms.php
+++ b/src/Admin/SettingsPages/Forms.php
@@ -113 +113 @@
+                            // FIX: esc_html( $login_url )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo $login_url; ?>" class="<?php echo $login_menu_active; ?>">
```

### 🟠 XSS — `src/Admin/SettingsPages/Forms.php:118` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Forms.php
+++ b/src/Admin/SettingsPages/Forms.php
@@ -118 +118 @@
+                            // FIX: esc_html( $registration_url )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo $registration_url; ?>" class="<?php echo $registration_menu_active; ?>">
```

### 🟠 XSS — `src/Admin/SettingsPages/Forms.php:124` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Forms.php
+++ b/src/Admin/SettingsPages/Forms.php
@@ -124 +124 @@
+                            // FIX: esc_html( $password_reset_url )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo $password_reset_url; ?>" class="<?php echo $password_reset_menu_active; ?>">
```

### 🟠 XSS — `src/Admin/SettingsPages/Forms.php:129` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Forms.php
+++ b/src/Admin/SettingsPages/Forms.php
@@ -129 +129 @@
+                            // FIX: esc_html( $edit_profile_url )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo $edit_profile_url; ?>" class="<?php echo $edit_profile_menu_active; ?>">
```

### 🟠 XSS — `src/Admin/SettingsPages/Forms.php:136` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Forms.php
+++ b/src/Admin/SettingsPages/Forms.php
@@ -136 +136 @@
+                                // FIX: esc_html( $melange_url )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="<?php echo $melange_url; ?>" class="<?php echo $melange_menu_active; ?>">
```

### 🟠 XSS — `src/Admin/SettingsPages/Forms.php:144` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Forms.php
+++ b/src/Admin/SettingsPages/Forms.php
@@ -144 +144 @@
+                            // FIX: esc_html( $user_profile_url )   /* or esc_attr / wp_kses_post depending on context */
                             <a href="<?php echo $user_profile_url; ?>" class="<?php echo $user_profile_menu_active; ?>">
```

### 🟠 HEADER_INJECTION — `src/Membership/Controllers/FrontendController.php:180` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/src/Membership/Controllers/FrontendController.php
+++ b/src/Membership/Controllers/FrontendController.php
@@ -180 +180 @@
+            // FIX: strip CR/LF and sanitize before header( $path )
             setcookie('NO_CACHE', '1', time() + 0, $path, $domain);
```

### 🟠 XSS — `src/Themes/DragDrop/AbstractMemberDirectoryTheme.php:409` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches short_echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches short_echo

**Suggested fix (diff):**

```diff
--- a/src/Themes/DragDrop/AbstractMemberDirectoryTheme.php
+++ b/src/Themes/DragDrop/AbstractMemberDirectoryTheme.php
@@ -409 +409 @@
+                    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                     <?= $this->get_sort_field_label($default_sort_field) ?>
```

### 🟡 XSS — `src/ContentProtection/views/view.access-condition.php:74` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/ContentProtection/views/view.access-condition.php
+++ b/src/ContentProtection/views/view.access-condition.php
@@ -74 +74 @@
+// FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
 <?= $user->user_login ?> (<?= $user->user_email ?>)
```

### 🟢 PATH_TRAVERSAL — `src/Functions/GlobalFunctions.php:1235` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $type)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/Functions/GlobalFunctions.php
+++ b/src/Functions/GlobalFunctions.php
@@ -1235 +1235 @@
+// FIX: sanitize_file_name( basename( $type ) ) + base-dir containment check
 @unlink(PPRESS_ERROR_LOG_FOLDER . "{$type}-{$file_token}.log");
```

### 🟢 RCE — `src/Functions/GlobalFunctions.php:1701` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $var)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Functions/GlobalFunctions.php
+++ b/src/Functions/GlobalFunctions.php
@@ -1701 +1701 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $var ) + allowlist
 return is_scalar($var) ? call_user_func($callback, $var) : $var;
```

### 🟢 RCE — `src/Membership/PaymentMethods/Stripe/Stripe.php:1031` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/Membership/PaymentMethods/Stripe/Stripe.php
+++ b/src/Membership/PaymentMethods/Stripe/Stripe.php
@@ -1031 +1031 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $callable ) + allowlist
 call_user_func([$callable, 'handle'], $event['data']['object']);
```

### 🔵 RCE — `src/Functions/custom-settings-api.php:300` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches call_user_func, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Functions/custom-settings-api.php
+++ b/src/Functions/custom-settings-api.php
@@ -300 +300 @@
+            // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_callable ) + allowlist
             call_user_func($sanitize_callable, $_POST[$this->option_name]),
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:79` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -79 +79 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <img style="width: 450px;height:auto" src="<?= ppress_get_cover_image_url($user->ID) ?>">
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:178` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -178 +178 @@
+        // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="wp-user-avatar" id="<?php echo ($user == 'add-new-user') ? 'wp-user-avatar' : 'wp-user-avatar-existing' ?>" value="<?php echo $wpua; ?>"/>
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:182` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -182 +182 @@
+        // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
         <p id="<?php echo ($user == 'add-new-user') ? 'wpua-add-button' : 'wpua-add-button-existing' ?>">
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:183` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -183 +183 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <button type="button" class="button" id="<?php echo ($user == 'add-new-user') ? 'wpua-add' : 'wpua-add-existing' ?>" name="<?php echo ($user == 'add-new-user') ? 'wpua-add' : 'wpua-add-existing' ?>" data-title="<?php _e('Choose Image', 'wp-user-avatar'); ?>: <?php echo(! empty($user->display_name) ? $user->display_name : ''); ?>"><?php _e('Choose Image', 'wp-user-avatar'); ?></button>
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:187` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -187 +187 @@
+        // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
         <p id="<?php echo ($user == 'add-new-user') ? 'wpua-upload-button' : 'wpua-upload-button-existing' ?>">
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:188` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -188 +188 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <input name="wpua-file" id="<?php echo ($user == 'add-new-user') ? 'wpua-file' : 'wpua-file-existing' ?>" type="file"/>
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:189` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -189 +189 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <button type="submit" class="button" id="<?php echo ($user == 'add-new-user') ? 'wpua-upload' : 'wpua-upload-existing' ?>" name="submit" value="<?php _e('Upload', 'wp-user-avatar'); ?>"><?php _e('Upload', 'wp-user-avatar'); ?></button>
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:191` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -191 +191 @@
+        // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
         <p id="<?php echo ($user == 'add-new-user') ? 'wpua-upload-messages' : 'wpua-upload-messages-existing' ?>">
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:193` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -193 +193 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <span id="<?php echo ($user == 'add-new-user') ? 'wpua-allowed-files' : 'wpua-allowed-files-existing' ?>" class="description"><?php _e('Allowed Files', 'wp-user-avatar'); ?>: <?php _e('<code>jpg jpeg png gif</code>', 'wp-user-avatar'); ?></span>
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:196` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -196 +196 @@
+        // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
         <div id="<?php echo ($user == 'add-new-user') ? 'wpua-images' : 'wpua-images-existing' ?>" class="<?php echo $hide_images; ?>">
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:197` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -197 +197 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <p id="<?php echo ($user == 'add-new-user') ? 'wpua-preview' : 'wpua-preview-existing' ?>">
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:201` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -201 +201 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <p id="<?php echo ($user == 'add-new-user') ? 'wpua-thumbnail' : 'wpua-thumbnail-existing' ?>">
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:205` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -205 +205 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <p id="<?php echo ($user == 'add-new-user') ? 'wpua-remove-button' : 'wpua-remove-button-existing' ?>" class="<?php echo $hide_remove; ?>">
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:206` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -206 +206 @@
+                // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
                 <button type="button" class="button" id="<?php echo ($user == 'add-new-user') ? 'wpua-remove' : 'wpua-remove-existing' ?>" name="wpua-remove"><?php _e('Remove Image', 'wp-user-avatar'); ?></button>
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:208` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -208 +208 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <p id="<?php echo ($user == 'add-new-user') ? 'wpua-undo-button' : 'wpua-undo-button-existing' ?>">
```

### ⚪ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:209` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -209 +209 @@
+                // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
                 <button type="button" class="button" id="<?php echo ($user == 'add-new-user') ? 'wpua-undo' : 'wpua-undo-existing' ?>" name="wpua-undo"><?php _e('Undo', 'wp-user-avatar'); ?></button>
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Membership/Controllers/CheckoutController.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ppress_process_checkout`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax process_checkout() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/SettingsPages/LicenseUpgrader.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ppress_connect_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler process() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `src/Membership/PaymentMethods/Stripe/Stripe.php:1006` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Membership/PaymentMethods/Stripe/Stripe.php
+++ b/src/Membership/PaymentMethods/Stripe/Stripe.php
@@ -1006 +1006 @@
+        // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
         $payload    = @file_get_contents('php://input');
```

### ⚫ PATH_TRAVERSAL — `src/Classes/EditUserProfile.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $atts); second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/Classes/EditUserProfile.php
+++ b/src/Classes/EditUserProfile.php
@@ -463 +463 @@
+// FIX: sanitize_file_name( basename( $slug ) ) + base-dir containment check
 unlink(PPRESS_COVER_IMAGE_UPLOAD_DIR . $slug);
```

### ⚫ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -82 +82 @@
+                // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
                 <a href="#" class="button ppress-remove-cover-photo" data-user_id="<?= esc_attr($user->ID) ?>"><?php esc_attr_e('Remove', 'wp-user-avatar'); ?></a>
```

### ⚫ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -192 +192 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <span id="<?php echo ($user == 'add-new-user') ? 'wpua-max-upload' : 'wpua-max-upload-existing' ?>" class="description"><?php printf(__('Maximum upload file size: %d%s.', 'wp-user-avatar'), esc_html($wpua_upload_size_limit_with_units), esc_html('KB')); ?></span>
```

### ⚫ XSS — `deprecated/wp-user-avatar/includes/class-wp-user-avatar.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
+++ b/deprecated/wp-user-avatar/includes/class-wp-user-avatar.php
@@ -192 +192 @@
+            // FIX: esc_html( $user )   /* or esc_attr / wp_kses_post depending on context */
             <span id="<?php echo ($user == 'add-new-user') ? 'wpua-max-upload' : 'wpua-max-upload-existing' ?>" class="description"><?php printf(__('Maximum upload file size: %d%s.', 'wp-user-avatar'), esc_html($wpua_upload_size_limit_with_units), esc_html('KB')); ?></span>
```

### ⚫ XSS — `src/Admin/SettingsPages/Membership/CustomersPage/SettingsPage.php:565` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Membership/CustomersPage/SettingsPage.php
+++ b/src/Admin/SettingsPages/Membership/CustomersPage/SettingsPage.php
@@ -565 +565 @@
+            // FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="status" value="' . esc_attr($_GET['status']) . '" />';
```

### ⚫ XSS — `src/Admin/SettingsPages/Membership/OrdersPage/SettingsPage.php:598` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Membership/OrdersPage/SettingsPage.php
+++ b/src/Admin/SettingsPages/Membership/OrdersPage/SettingsPage.php
@@ -598 +598 @@
+            // FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="status" value="' . esc_attr($_GET['status']) . '" />';
```

### ⚫ XSS — `src/Admin/SettingsPages/Membership/OrdersPage/SettingsPage.php:601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Membership/OrdersPage/SettingsPage.php
+++ b/src/Admin/SettingsPages/Membership/OrdersPage/SettingsPage.php
@@ -601 +601 @@
+            // FIX: esc_html( $_GET['by_ci'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="by_ci" value="' . esc_attr($_GET['by_ci']) . '" />';
```

### ⚫ XSS — `src/Admin/SettingsPages/Membership/SubscriptionsPage/SettingsPage.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Membership/SubscriptionsPage/SettingsPage.php
+++ b/src/Admin/SettingsPages/Membership/SubscriptionsPage/SettingsPage.php
@@ -236 +236 @@
+            // FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="status" value="' . esc_attr($_GET['status']) . '" />';
```

### ⚫ XSS — `src/Admin/SettingsPages/Membership/views/coupons-page-sidebar.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Membership/views/coupons-page-sidebar.php
+++ b/src/Admin/SettingsPages/Membership/views/coupons-page-sidebar.php
@@ -11 +11 @@
+                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="submitdelete deletion pp-confirm-delete" href="<?= CouponWPListTable::delete_coupon_url(absint($_GET['id'])); ?>">
```

### ⚫ XSS — `src/Admin/SettingsPages/Membership/views/groups-page-sidebar.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Membership/views/groups-page-sidebar.php
+++ b/src/Admin/SettingsPages/Membership/views/groups-page-sidebar.php
@@ -11 +11 @@
+                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="submitdelete deletion pp-confirm-delete" href="<?= GroupWPListTable::delete_group_url(absint($_GET['id'])); ?>">
```

### ⚫ XSS — `src/Admin/SettingsPages/Membership/views/orders/order-item-metabox.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Membership/views/orders/order-item-metabox.php
+++ b/src/Admin/SettingsPages/Membership/views/orders/order-item-metabox.php
@@ -104 +104 @@
+                        // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" id="ppress_order_id" value="<?= absint($_GET['id']) ?>">
```

### ⚫ XSS — `src/Admin/SettingsPages/Membership/views/plans-page-sidebar.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Admin/SettingsPages/Membership/views/plans-page-sidebar.php
+++ b/src/Admin/SettingsPages/Membership/views/plans-page-sidebar.php
@@ -11 +11 @@
+                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="submitdelete deletion pp-confirm-delete" href="<?= PlanWPListTable::delete_plan_url(absint($_GET['id'])); ?>">
```

### ⚫ XSS — `src/ContentProtection/views/include.view-sidebar.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ContentProtection/views/include.view-sidebar.php
+++ b/src/ContentProtection/views/include.view-sidebar.php
@@ -11 +11 @@
+                // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a class="submitdelete deletion pp-confirm-delete" href="<?= WPListTable::delete_rule_url(absint($_GET['id'])); ?>">
```

### ⚫ XSS — `src/ContentProtection/views/include.view.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ContentProtection/views/include.view.php
+++ b/src/ContentProtection/views/include.view.php
@@ -113 +113 @@
+                    // FIX: esc_html( $dbData )   /* or esc_attr / wp_kses_post depending on context */
                     <input value="<?= esc_attr(ppressPOST_var('title', ppress_var($dbData, 'title'), false, $postedData)) ?>" style="width:100%!important;max-width:100%!important;" type="text" name="ppress_cc_data[title]" id="title">
```

### ⚫ XSS — `src/ShortcodeParser/MyAccount/edit-profile.tmpl.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/ShortcodeParser/MyAccount/edit-profile.tmpl.php
+++ b/src/ShortcodeParser/MyAccount/edit-profile.tmpl.php
@@ -46 +46 @@
+                        // FIX: esc_html( $menu_id )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="<?= esc_url(remove_query_arg('edit', add_query_arg('epview', $menu_id))) ?>" class="profilepress-myaccount-submenu-item<?= $is_active ?>">
```

### ⚫ XSS — `src/Themes/DragDrop/AbstractMemberDirectoryTheme.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Themes/DragDrop/AbstractMemberDirectoryTheme.php
+++ b/src/Themes/DragDrop/AbstractMemberDirectoryTheme.php
@@ -408 +408 @@
+                // FIX: esc_html( $sortby_query_key )   /* or esc_attr / wp_kses_post depending on context */
                 <a href=" <?= esc_url(add_query_arg([$sortby_query_key => $default_sort_field])) ?>" class="ppressmd-member-directory-sorting-a-text">
```

### ⚫ XSS — `src/Widgets/TabbedWidget.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Widgets/TabbedWidget.php
+++ b/src/Widgets/TabbedWidget.php
@@ -124 +124 @@
+                    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                     <form data-pp-form-submit="login" method="post" action="<?php echo esc_url_raw($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `src/Widgets/TabbedWidget.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Widgets/TabbedWidget.php
+++ b/src/Widgets/TabbedWidget.php
@@ -141 +141 @@
+                                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                                 <input type="text" name="tabbed-login-name" value="<?php echo esc_attr(ppress_var($_POST, 'tabbed-login-name', '')); ?>" placeholder="<?php echo $login_placeholder; ?>" required/>
```

### ⚫ XSS — `src/Widgets/TabbedWidget.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Widgets/TabbedWidget.php
+++ b/src/Widgets/TabbedWidget.php
@@ -144 +144 @@
+                                // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                                 <input name="tabbed-login-password" value="<?php echo esc_attr(ppress_var($_POST, 'tabbed-login-password', '')); ?>" type="password" placeholder="<?php echo esc_html__('Password', 'wp-user-avatar'); ?>" required/>
```

### ⚫ XSS — `src/Widgets/TabbedWidget.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Widgets/TabbedWidget.php
+++ b/src/Widgets/TabbedWidget.php
@@ -162 +162 @@
+                        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                         <form data-pp-form-submit="signup" method="post" action="<?php echo esc_url_raw($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `src/Widgets/TabbedWidget.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Widgets/TabbedWidget.php
+++ b/src/Widgets/TabbedWidget.php
@@ -166 +166 @@
+                                    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="text" name="tabbed-reg-username" placeholder="<?php echo esc_html__('Username', 'wp-user-avatar'); ?>" value="<?php echo esc_attr(ppress_var($_POST, 'tabbed-reg-username', '')); ?>" required/>
```

### ⚫ XSS — `src/Widgets/TabbedWidget.php:169` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Widgets/TabbedWidget.php
+++ b/src/Widgets/TabbedWidget.php
@@ -169 +169 @@
+                                    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="email" name="tabbed-reg-email" placeholder="<?php echo esc_html__('Email', 'wp-user-avatar'); ?>" value="<?php echo esc_attr(ppress_var($_POST, 'tabbed-reg-email', '')); ?>" required/>
```

### ⚫ XSS — `src/Widgets/TabbedWidget.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Widgets/TabbedWidget.php
+++ b/src/Widgets/TabbedWidget.php
@@ -172 +172 @@
+                                    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="password" name="tabbed-reg-password" placeholder="<?php echo esc_html__('Password', 'wp-user-avatar'); ?>" value="<?php echo esc_attr(ppress_var($_POST, 'tabbed-reg-password', '')); ?>" required/>
```

### ⚫ XSS — `src/Widgets/TabbedWidget.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Widgets/TabbedWidget.php
+++ b/src/Widgets/TabbedWidget.php
@@ -188 +188 @@
+                        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                         <form data-pp-form-submit="passwordreset" method="post" action="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>">
```

### ⚫ XSS — `src/Widgets/TabbedWidget.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Widgets/TabbedWidget.php
+++ b/src/Widgets/TabbedWidget.php
@@ -191 +191 @@
+                                    // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
                                     <input name="tabbed-user-login" value="<?php echo esc_attr(ppress_var($_POST, 'tabbed-user-login', '')); ?>" type="text" placeholder="<?php echo esc_html__('Username or E-mail:', 'wp-user-avatar'); ?>" required/>
```

---

```
======================================
Round Summary

Target:          wp-user-avatar
Version:         4.16.19
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      33  FalsePositives(x-verified): 26
Root Cause:      $file       = wp_handle_upload($_FILES['wpua-file'], array('test_form' => false)
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
