# Vulnerability Scan Report — `profile-builder` v3.16.5

- Generated: 2026-07-24 08:31:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `45e764c08e0eac5999efaca16e159bbf1fb57b3123b8605e647440ed691ef60d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 21 |

## Findings (candidates / confirmed)

### 🟠 XSS — `front-end/default-fields/fields-functions.php:35` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/front-end/default-fields/fields-functions.php
+++ b/front-end/default-fields/fields-functions.php
@@ -35 +35 @@
+	// FIX: esc_html( $admin_fields )   /* or esc_attr / wp_kses_post depending on context */
 	echo $admin_fields; //phpcs:ignore  WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟠 FILE_UPLOAD — `front-end/default-fields/upload/upload_helper_functions.php:407` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/front-end/default-fields/upload/upload_helper_functions.php
+++ b/front-end/default-fields/upload/upload_helper_functions.php
@@ -407 +407 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $file = wp_handle_upload($_FILES[$field_name], $upload_overrides);
```

### 🟢 OPEN_REDIRECT — `admin/advanced-settings/includes/forms/confirm-user-email-change.php:235` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/admin/advanced-settings/includes/forms/confirm-user-email-change.php
+++ b/admin/advanced-settings/includes/forms/confirm-user-email-change.php
@@ -235 +235 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 wp_redirect( $redirect_url );
```

### 🟢 OPEN_REDIRECT — `features/content-restriction/content-restriction-functions.php:316` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/features/content-restriction/content-restriction-functions.php
+++ b/features/content-restriction/content-restriction-functions.php
@@ -316 +316 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 wp_redirect( apply_filters( 'wppb_restricted_post_redirect_url', $redirect_url ) );
```

### 🟢 XSS — `features/content-restriction/content-restriction-meta-box.php:245` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/features/content-restriction/content-restriction-meta-box.php
+++ b/features/content-restriction/content-restriction-meta-box.php
@@ -245 +245 @@
+// FIX: esc_html( $wppb_content_restrict_type )   /* or esc_attr / wp_kses_post depending on context */
 <input type="radio" id="wppb-content-restrict-type-default" value="default" <?php if( empty( $wppb_content_restrict_type ) || $wppb_content_restrict_type == 'default' ) echo 'checked="checked"'; ?> name="wppb-content-restrict-type">
```

### 🟢 XSS — `features/content-restriction/content-restriction-meta-box.php:346` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/features/content-restriction/content-restriction-meta-box.php
+++ b/features/content-restriction/content-restriction-meta-box.php
@@ -346 +346 @@
+// FIX: esc_html( $wppb_content_restrict_type )   /* or esc_attr / wp_kses_post depending on context */
 <div id="wppb-meta-box-fields-wrapper-restriction-redirect-url" class="wppb-meta-box-fields-wrapper cozmoslabs-form-subsection-wrapper <?php echo ( $wppb_content_restrict_type == 'redirect' ? 'wppb-content-restriction-enabled' : '' ); ?>">
```

### 🟢 XSS — `front-end/login.php:214` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/front-end/login.php
+++ b/front-end/login.php
@@ -214 +214 @@
+// FIX: esc_html( $args['echo'] )   /* or esc_attr / wp_kses_post depending on context */
 if ( $args['echo'] )
```

### 🟢 XSS — `front-end/login.php:579` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $atts)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/front-end/login.php
+++ b/front-end/login.php
@@ -579 +579 @@
+// FIX: esc_html( $form_args )   /* or esc_attr / wp_kses_post depending on context */
 $form_args = array( 'echo' => false, 'id_submit' => 'wppb-submit', 'is_ajax_form' => $is_ajax_form );
```

### 🟢 XSS — `front-end/recover.php:89` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $post_data)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/front-end/recover.php
+++ b/front-end/recover.php
@@ -89 +89 @@
+// FIX: esc_html( $recover_inputPassword )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'wppb_recover_password_form_input', $recover_inputPassword, $passw_one, $passw_two, $user->ID ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 XSS — `front-end/recover.php:136` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $post_data)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/front-end/recover.php
+++ b/front-end/recover.php
@@ -136 +136 @@
+// FIX: esc_html( $recover_input )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'wppb_recover_password_generate_password_input', $recover_input, trim( $username_email ) ); //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🔵 LFI — `add-ons-free/import-export/inc/class-pbie-import.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/add-ons-free/import-export/inc/class-pbie-import.php
+++ b/add-ons-free/import-export/inc/class-pbie-import.php
@@ -87 +87 @@
+                    // FIX: use an allowlist; validate_file($json_content) and restrict to a known base dir
                     $json_content = file_get_contents($_FILES['cozmos-upload']['tmp_name']); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
```

### 🔵 LFI — `add-ons-free/labels-edit/inc/class-pble-import.php:61` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/add-ons-free/labels-edit/inc/class-pble-import.php
+++ b/add-ons-free/labels-edit/inc/class-pble-import.php
@@ -61 +61 @@
+				// FIX: use an allowlist; validate_file($json_content) and restrict to a known base dir
 				$json_content = file_get_contents( $_FILES['pble-upload']['tmp_name'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
```

### 🔵 LFI — `assets/misc/divi/profile-builder-divi-extension.php:162` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/assets/misc/divi/profile-builder-divi-extension.php
+++ b/assets/misc/divi/profile-builder-divi-extension.php
@@ -162 +162 @@
+                        // FIX: use an allowlist; validate_file($_POST) and restrict to a known base dir
                         'include'    => array_key_exists('include', $_POST)    && $_POST['include']    !== 'undefined' ? pb_divi_parse_ids($_POST['include'])      : '',
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/setup-wizard.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_setup_wizard_newsletter_subscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax dismiss_setup_wizard_newsletter_subscribe() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `admin/advanced-settings/includes/forms/confirm-user-email-change.php:289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/admin/advanced-settings/includes/forms/confirm-user-email-change.php
+++ b/admin/advanced-settings/includes/forms/confirm-user-email-change.php
@@ -289 +289 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $_GET, home_url() ) )
     wp_redirect( remove_query_arg( array_keys( $_GET ), wppb_curpageurl() ) );
```

### ⚫ FILE_UPLOAD — `add-ons-free/import-export/inc/class-pbie-import.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/add-ons-free/import-export/inc/class-pbie-import.php
+++ b/add-ons-free/import-export/inc/class-pbie-import.php
@@ -91 +91 @@
+                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                     move_uploaded_file( $_FILES['cozmos-upload']['tmp_name'], $target );
```

### ⚫ XSS — `front-end/class-formbuilder.php:522` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/front-end/class-formbuilder.php
+++ b/front-end/class-formbuilder.php
@@ -522 +522 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo $this->wppb_output_form_fields( $_REQUEST, $field_check_errors, $this->args['form_fields'] ); /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped */  /* properly escaped when created */
```

### ⚫ XSS — `front-end/class-formbuilder.php:523` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/front-end/class-formbuilder.php
+++ b/front-end/class-formbuilder.php
@@ -523 +523 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo apply_filters( 'wppb_after_form_fields', '</ul>', $this->args['form_type'], $this->args['ID'], $_REQUEST ); /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped */
```

### ⚫ XSS — `front-end/class-formbuilder.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/front-end/class-formbuilder.php
+++ b/front-end/class-formbuilder.php
@@ -529 +529 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             echo apply_filters( 'wppb_form_bottom', '</ul>', $this->args['form_type'], $this->args['ID'], $_REQUEST ); /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped */
```

### ⚫ SQLI — `admin/advanced-settings/includes/shortcodes/resend-activation.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/advanced-settings/includes/shortcodes/resend-activation.php
+++ b/admin/advanced-settings/includes/shortcodes/resend-activation.php
@@ -28 +28 @@
+ 		// FIX: $wpdb->prepare( "... WHERE col = %s", $sql_result )   /* never interpolate raw */
  		$sql_result = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM " . $wpdb->base_prefix . "signups WHERE user_email = %s", sanitize_email( $_REQUEST['email'] ) ), ARRAY_A );
```

### ⚫ XSS — `admin/pms-cross-promotion.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pms-cross-promotion.php
+++ b/admin/pms-cross-promotion.php
@@ -22 +22 @@
+        // FIX: esc_html( $_POST['wppb_add_on_index'] )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_html( sanitize_text_field( $_POST['wppb_add_on_index'] ) );
```

### ⚫ XSS — `admin/pms-cross-promotion.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pms-cross-promotion.php
+++ b/admin/pms-cross-promotion.php
@@ -38 +38 @@
+        // FIX: esc_html( $_POST['wppb_add_on_index'] )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_html( sanitize_text_field( $_POST['wppb_add_on_index'] ) );
```

### ⚫ XSS — `assets/lib/class-list-table.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/lib/class-list-table.php
+++ b/assets/lib/class-list-table.php
@@ -207 +207 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';//phpcs:ignore
```

### ⚫ XSS — `assets/lib/class-list-table.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/lib/class-list-table.php
+++ b/assets/lib/class-list-table.php
@@ -209 +209 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';//phpcs:ignore
```

### ⚫ XSS — `assets/lib/class-list-table.php:211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/lib/class-list-table.php
+++ b/assets/lib/class-list-table.php
@@ -211 +211 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';//phpcs:ignore
```

### ⚫ XSS — `assets/lib/class-list-table.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/lib/class-list-table.php
+++ b/assets/lib/class-list-table.php
@@ -213 +213 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';//phpcs:ignore
```

### ⚫ XSS — `assets/lib/class-list-table.php:445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/lib/class-list-table.php
+++ b/assets/lib/class-list-table.php
@@ -445 +445 @@
+				// FIX: esc_html( $mode )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<a href='" . esc_url( add_query_arg( 'mode', $mode, $_SERVER['REQUEST_URI'] ) ) . "' $class><img id='view-switch-$mode' src='" . esc_url( includes_url( 'images/blank.gif' ) ) . "' width='20' height='20' title='$title' alt='$title' /></a>\n";//phpcs:ignore
```

### ⚫ XSS — `assets/lib/wck-api/wordpress-creation-kit.php:1364` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/lib/wck-api/wordpress-creation-kit.php
+++ b/assets/lib/wck-api/wordpress-creation-kit.php
@@ -1364 +1364 @@
+            // FIX: esc_html( $_GET['wckerrormessages'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<script type="text/javascript">alert("'.  str_replace( '%0A', '\n', esc_js( urldecode( base64_decode( $_GET['wckerrormessages'] ) ) ) ) .'")</script>';//phpcs:ignore
```

### ⚫ OPEN_REDIRECT — `assets/misc/plugin-compatibilities.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/misc/plugin-compatibilities.php
+++ b/assets/misc/plugin-compatibilities.php
@@ -236 +236 @@
+								// FIX: wp_safe_redirect( wp_validate_redirect( $_REQUEST['edd_redirect'], home_url() ) )
 								wp_redirect( esc_url_raw( $_REQUEST['edd_redirect'] ) );
```

### ⚫ XSS — `features/email-confirmation/class-email-confirmation.php:492` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/features/email-confirmation/class-email-confirmation.php
+++ b/features/email-confirmation/class-email-confirmation.php
@@ -492 +492 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo isset( $_REQUEST['page'] ) ? esc_attr( sanitize_text_field( $_REQUEST['page'] ) ) : ''; ?>" />
```

### ⚫ SQLI — `front-end/login.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/front-end/login.php
+++ b/front-end/login.php
@@ -241 +241 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $username )   /* never interpolate raw */
 					$username = $wpdb->get_var($wpdb->prepare("SELECT user_login FROM $wpdb->users WHERE user_email= %s LIMIT 1", sanitize_email($_POST['log'])));
```

### ⚫ SQLI — `front-end/login.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/front-end/login.php
+++ b/front-end/login.php
@@ -257 +257 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $username )   /* never interpolate raw */
 					$username = $wpdb->get_var( $wpdb->prepare( "SELECT user_login FROM $wpdb->users WHERE user_email= %s LIMIT 1", sanitize_email( $_POST['log'] ) ) );
```

### ⚫ XSS — `front-end/recover.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/front-end/recover.php
+++ b/front-end/recover.php
@@ -96 +96 @@
+			// FIX: esc_html( $_GET['key'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input name="key" type="hidden" id="key" value="<?php echo esc_attr( isset( $_GET['key'] ) ? sanitize_text_field( $_GET['key'] ) : '' ) ?>" />
```

### ⚫ XSS — `front-end/recover.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/front-end/recover.php
+++ b/front-end/recover.php
@@ -97 +97 @@
+			// FIX: esc_html( $_GET['login'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input name="login" type="hidden" id="login" value="<?php echo esc_attr( isset( $_GET['login'] ) ? sanitize_text_field( $_GET['login'] ) : '' ) ?>" />
```

### ⚫ XSS — `update/class-edd-sl-plugin-updater.php:890` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/update/class-edd-sl-plugin-updater.php
+++ b/update/class-edd-sl-plugin-updater.php
@@ -890 +890 @@
+                // FIX: esc_html( $_GET['message'] )   /* or esc_attr / wp_kses_post depending on context */
                 <p><?php echo wp_kses_post( urldecode( $_GET['message'] ) );//phpcs:ignore ?></p>
```

---

```
======================================
Round Summary

Target:          profile-builder
Version:         3.16.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 21
Root Cause:      echo $admin_fields; //phpcs:ignore  WordPress.Security.EscapeOutput.OutputNotEsc
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
