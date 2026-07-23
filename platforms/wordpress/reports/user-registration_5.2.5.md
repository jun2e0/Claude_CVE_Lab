# Vulnerability Scan Report — `user-registration` v5.2.5

- Generated: 2026-07-23 03:22:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bde859b4f4784f0d3455559d7dcce4daa86631affae9c7b8e5e2ff7a7c48fbda`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 18 |
| ⚫ likely_false_positive | 44 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/admin/class-ur-admin-import-export-forms.php:146` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ur-admin-import-export-forms.php
+++ b/includes/admin/class-ur-admin-import-export-forms.php
@@ -146 +146 @@
+				// FIX: use an allowlist; validate_file($form_datas_obj) and restrict to a known base dir
 				$form_datas_obj = json_decode( file_get_contents( $_FILES['jsonfile']['tmp_name'] ) ); // @codingStandardsIgnoreLine
```

### 🟠 XSS — `includes/admin/functions-ur-admin.php:1012` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/functions-ur-admin.php
+++ b/includes/admin/functions-ur-admin.php
@@ -1012 +1012 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="ur-admin-page-topnav <?php echo isset( $_GET['page'] ) && ( 'user-registration-dashboard' === $_GET['page'] ) ? 'ur-dashboard-page-topnav' : ''; ?>" id="ur-lists-page-topnav">
```

### 🟢 HEADER_INJECTION — `includes/admin/class-ur-admin-export-users.php:136` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ur-admin-export-users.php
+++ b/includes/admin/class-ur-admin-export-users.php
@@ -136 +136 @@
+// FIX: strip CR/LF and sanitize before header( $file_name )
 header( "Content-Disposition: attachment;filename=\"{$file_name}\";charset=utf-8" );
```

### 🟢 LFI — `includes/admin/settings/class-ur-members-list-table.php:172` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-members-list-table.php
+++ b/includes/admin/settings/class-ur-members-list-table.php
@@ -172 +172 @@
+// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 $args['include'] = ! empty( $valid_users ) ? $valid_users : array( 999999999 );
```

### 🟢 OPEN_REDIRECT — `includes/class-ur-form-handler.php:869` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-ur-form-handler.php
+++ b/includes/class-ur-form-handler.php
@@ -869 +869 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 wp_redirect( $redirect );
```

### 🟢 LFI — `includes/functions-ur-core.php:1254` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $class_key)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -1254 +1254 @@
+// FIX: use an allowlist; validate_file($class_path) and restrict to a known base dir
 include_once $class_path;
```

### 🟢 SQLI — `includes/functions-ur-core.php:3871` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $login_page_id)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -3871 +3871 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $matched )   /* never interpolate raw */
 $matched = $wpdb->get_var(
```

### 🟢 SQLI — `includes/functions-ur-core.php:3876` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $login_page_id)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -3876 +3876 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $matched )   /* never interpolate raw */
 $matched = $wpdb->get_var(
```

### 🟢 SQLI — `includes/functions-ur-core.php:3907` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $lost_password_page_id)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -3907 +3907 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $matched )   /* never interpolate raw */
 $matched = $wpdb->get_var(
```

### 🟢 SQLI — `includes/functions-ur-core.php:3912` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $lost_password_page_id)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -3912 +3912 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $matched )   /* never interpolate raw */
 $matched = $wpdb->get_var(
```

### 🔵 XSS — `templates/myaccount/form-login.php:271` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -271 +271 @@
+												// FIX: esc_html( $is_login_settings )   /* or esc_attr / wp_kses_post depending on context */
 												echo $is_login_settings ? 'disabled' : '';
```

### 🔵 XSS — `templates/myaccount/form-login.php:311` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -311 +311 @@
+								// FIX: esc_html( $is_login_settings )   /* or esc_attr / wp_kses_post depending on context */
 								class="user-registration-Button button ur-submit-button <?php echo ( $is_login_settings || ( isset( $_GET['ur_login_preview'] ) && $_GET['ur_login_preview'] ) ) ? 'ur-disabled-btn' : ''; ?>"
```

### 🔵 XSS — `templates/myaccount/form-login.php:317` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -317 +317 @@
+								// FIX: esc_html( $is_login_settings )   /* or esc_attr / wp_kses_post depending on context */
 								class="user-registration-Button button ur-submit-button <?php echo ( $is_login_settings || ( isset( $_GET['ur_login_preview'] ) && $_GET['ur_login_preview'] ) ) ? 'ur-disabled-btn' : ''; ?> "
```

### ⚪ HEADER_INJECTION — `includes/functions-ur-core.php:604` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -604 +604 @@
+		// FIX: strip CR/LF and sanitize before header( $name )
 		setcookie( $name, $value, $expire, COOKIEPATH ? COOKIEPATH : '/', COOKIE_DOMAIN, $secure, $httponly );
```

### ⚪ DESERIALIZE — `includes/functions-ur-core.php:3034` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -3034 +3034 @@
+				// FIX: json_decode($unserialized_value) OR unserialize($unserialized_value, ['allowed_classes' => false])
 				$unserialized_value = unserialize( $form_data['default'] );
```

### ⚪ SQLI — `includes/functions-ur-core.php:8357` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -8357 +8357 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $value )   /* never interpolate raw */
 				$value = $wpdb->get_var( "SELECT option_value FROM {$wpdb->prefix}options WHERE option_name = 'users_can_register';" ); // phpcs:ignore;
```

### ⚪ XSS — `modules/membership/includes/Admin/Views/member-create.php:51` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/member-create.php
+++ b/modules/membership/includes/Admin/Views/member-create.php
@@ -51 +51 @@
+											// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 											<?php echo ( ! empty( $_GET['action'] ) && 'view' === $_GET['action'] ) ? 'disabled' : ''; ?>
```

### ⚪ XSS — `modules/membership/includes/Admin/Views/member-create.php:72` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/member-create.php
+++ b/modules/membership/includes/Admin/Views/member-create.php
@@ -72 +72 @@
+											// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 											<?php echo ( ! empty( $_GET['action'] ) && 'view' === $_GET['action'] ) ? 'disabled' : ''; ?>
```

### ⚪ XSS — `modules/membership/includes/Admin/Views/member-create.php:95` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/member-create.php
+++ b/modules/membership/includes/Admin/Views/member-create.php
@@ -95 +95 @@
+											// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 											<?php echo ! empty( $_GET['action'] ) && 'view' === $_GET['action'] ? 'disabled' : ''; ?>
```

### ⚪ XSS — `modules/membership/includes/Admin/Views/member-create.php:118` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/member-create.php
+++ b/modules/membership/includes/Admin/Views/member-create.php
@@ -118 +118 @@
+											// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 											<?php echo ( ! empty( $_GET['action'] ) && 'view' === $_GET['action'] ) ? 'disabled' : ''; ?>
```

### ⚪ XSS — `modules/membership/includes/Admin/Views/member-create.php:143` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/member-create.php
+++ b/modules/membership/includes/Admin/Views/member-create.php
@@ -143 +143 @@
+												// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 												<?php echo ( ! empty( $_GET['action'] ) && 'view' === $_GET['action'] ) ? 'disabled' : ''; ?>
```

### ⚪ XSS — `modules/membership/includes/Admin/Views/member-create.php:167` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/member-create.php
+++ b/modules/membership/includes/Admin/Views/member-create.php
@@ -167 +167 @@
+												// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 												<?php echo ( ! empty( $_GET['action'] ) && 'view' === $_GET['action'] ) ? 'disabled' : ''; ?>
```

### ⚪ XSS — `modules/membership/includes/Admin/Views/member-create.php:190` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/member-create.php
+++ b/modules/membership/includes/Admin/Views/member-create.php
@@ -190 +190 @@
+										// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 										<?php echo ( ! empty( $_GET['action'] ) && 'view' === $_GET['action'] ) ? 'disabled' : ''; ?>
```

### ⚪ XSS — `modules/membership/includes/Admin/Views/member-create.php:226` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/member-create.php
+++ b/modules/membership/includes/Admin/Views/member-create.php
@@ -226 +226 @@
+									// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo ( ! empty( $_GET['action'] ) && 'view' === $_GET['action'] ) ? 'disabled' : ''; ?>
```

### ⚪ XSS — `modules/membership/includes/Admin/Views/member-create.php:247` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/member-create.php
+++ b/modules/membership/includes/Admin/Views/member-create.php
@@ -247 +247 @@
+									// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo ( ! empty( $_GET['action'] ) && 'view' === $_GET['action'] ) ? 'disabled' : ''; ?>
```

### ⚪ XSS — `modules/membership/includes/Templates/membership-registration-form.php:236` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Templates/membership-registration-form.php
+++ b/modules/membership/includes/Templates/membership-registration-form.php
@@ -236 +236 @@
+						// FIX: esc_html( $_GET['membership_id'] )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo isset( $_GET['membership_id'] ) && ! empty( $_GET['membership_id'] ) && $_GET['membership_id'] == $membership['ID'] ? 'checked' : ''; ?>
```

### ⚪ XSS — `modules/membership/includes/Templates/membership-registration-form.php:279` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Templates/membership-registration-form.php
+++ b/modules/membership/includes/Templates/membership-registration-form.php
@@ -279 +279 @@
+									// FIX: esc_html( $_GET['membership_id'] )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo isset( $_GET['membership_id'] ) && ! empty( $_GET['membership_id'] ) && $_GET['membership_id'] == $membership['ID'] ? 'checked' : ''; ?>
```

### ⚪ XSS — `templates/myaccount/form-login.php:196` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -196 +196 @@
+								// FIX: esc_html( $enable_field_icon )   /* or esc_attr / wp_kses_post depending on context */
 								style="<?php echo ( $enable_field_icon || $is_login_settings && is_plugin_active( 'user-registration-pro/user-registration.php' ) ) ? 'padding-left: 32px !important' : ''; ?>"
```

### ⚪ XSS — `templates/myaccount/form-login.php:197` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -197 +197 @@
+								// FIX: esc_html( $is_login_settings )   /* or esc_attr / wp_kses_post depending on context */
 								<?php echo $is_login_settings ? 'disabled' : ''; ?>
```

### ⚪ XSS — `templates/myaccount/form-login.php:221` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -221 +221 @@
+							// FIX: esc_html( $enable_field_icon )   /* or esc_attr / wp_kses_post depending on context */
 							style="<?php echo ( $enable_field_icon || $is_login_settings && is_plugin_active( 'user-registration-pro/user-registration.php' ) ) ? 'padding-left: 32px !important' : ''; ?>"
```

### ⚪ XSS — `templates/myaccount/form-login.php:222` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -222 +222 @@
+							// FIX: esc_html( $is_login_settings )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo $is_login_settings ? 'disabled' : ''; ?>
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/abstracts/abstract-ur-list-table.php:721` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/abstracts/abstract-ur-list-table.php
+++ b/includes/abstracts/abstract-ur-list-table.php
@@ -721 +721 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce' ), wp_unslash( $_SERVER['REQUEST_URI'] ) ) ); // phpcs:ignore
```

### ⚫ SSRF — `includes/functions-ur-core.php:5176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -5176 +5176 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_get( 'https://hcaptcha.com/siteverify?secret=' . $secret_key . '&response=' . $recaptcha_value );
```

### ⚫ SSRF — `includes/functions-ur-core.php:5198` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -5198 +5198 @@
+// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 $data = wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify?secret=' . $secret_key . '&response=' . $recaptcha_value );
```

### ⚫ FILE_UPLOAD — `includes/class-ur-ajax.php:471` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-ur-ajax.php
+++ b/includes/class-ur-ajax.php
@@ -471 +471 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			if ( move_uploaded_file( $upload['tmp_name'], $file_path ) ) {
```

### ⚫ SSRF — `includes/functions-ur-core.php:5602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -5602 +5602 @@
+					// FIX: wp_http_validate_url( $data ) + host allowlist before the request
 					$data = wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify?secret=' . $secret_key . '&response=' . $captcha_response );
```

### ⚫ XSS — `includes/admin/class-ur-admin-registrations-table-list.php:216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ur-admin-registrations-table-list.php
+++ b/includes/admin/class-ur-admin-registrations-table-list.php
@@ -216 +216 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />'; // phpcs:ignore;
```

### ⚫ XSS — `includes/admin/class-ur-admin-registrations-table-list.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ur-admin-registrations-table-list.php
+++ b/includes/admin/class-ur-admin-registrations-table-list.php
@@ -219 +219 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />'; // phpcs:ignore;
```

### ⚫ XSS — `includes/admin/class-ur-admin-registrations-table-list.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ur-admin-registrations-table-list.php
+++ b/includes/admin/class-ur-admin-registrations-table-list.php
@@ -222 +222 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />'; // phpcs:ignore;
```

### ⚫ XSS — `includes/admin/class-ur-admin-registrations-table-list.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-ur-admin-registrations-table-list.php
+++ b/includes/admin/class-ur-admin-registrations-table-list.php
@@ -225 +225 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />'; // phpcs:ignore;
```

### ⚫ XSS — `includes/admin/settings/class-ur-members-list-table.php:938` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-members-list-table.php
+++ b/includes/admin/settings/class-ur-members-list-table.php
@@ -938 +938 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						<option value='<?php echo esc_attr( $id ); ?>' <?php echo esc_attr( $selected ); ?>><?php echo esc_html( $form ); ?></option>
```

### ⚫ XSS — `includes/admin/settings/class-ur-members-list-table.php:951` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-members-list-table.php
+++ b/includes/admin/settings/class-ur-members-list-table.php
@@ -951 +951 @@
+							// FIX: esc_html( $membership_key )   /* or esc_attr / wp_kses_post depending on context */
 							<option value='<?php echo esc_attr( $membership_key ); ?>' <?php echo esc_attr( $selected ); ?>><?php echo esc_html( $membership_label ); ?></option>
```

### ⚫ XSS — `includes/admin/settings/class-ur-members-list-table.php:972` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-members-list-table.php
+++ b/includes/admin/settings/class-ur-members-list-table.php
@@ -972 +972 @@
+								// FIX: esc_html( $role_key )   /* or esc_attr / wp_kses_post depending on context */
 								<option value='<?php echo esc_attr( $role_key ); ?>' <?php echo esc_attr( $selected ); ?>><?php echo esc_html( $role_label ); ?></option>
```

### ⚫ XSS — `includes/admin/settings/class-ur-members-list-table.php:1062` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-members-list-table.php
+++ b/includes/admin/settings/class-ur-members-list-table.php
@@ -1062 +1062 @@
+				// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . esc_attr( wp_unslash( $_REQUEST['orderby'] ) ) . '" />';
```

### ⚫ XSS — `includes/admin/settings/class-ur-members-list-table.php:1065` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-members-list-table.php
+++ b/includes/admin/settings/class-ur-members-list-table.php
@@ -1065 +1065 @@
+				// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . esc_attr( wp_unslash( $_REQUEST['order'] ) ) . '" />';
```

### ⚫ XSS — `includes/admin/settings/class-ur-members-list-table.php:1068` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-members-list-table.php
+++ b/includes/admin/settings/class-ur-members-list-table.php
@@ -1068 +1068 @@
+				// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `includes/admin/settings/class-ur-members-list-table.php:1071` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-members-list-table.php
+++ b/includes/admin/settings/class-ur-members-list-table.php
@@ -1071 +1071 @@
+				// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ XSS — `includes/admin/settings/class-ur-users-list-table.php:655` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-users-list-table.php
+++ b/includes/admin/settings/class-ur-users-list-table.php
@@ -655 +655 @@
+									// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 									<option value='<?php echo esc_attr( $id ); ?>' <?php echo esc_attr( $selected ); ?>><?php echo esc_html( $form ); ?></option>
```

### ⚫ XSS — `includes/admin/settings/class-ur-users-list-table.php:687` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-users-list-table.php
+++ b/includes/admin/settings/class-ur-users-list-table.php
@@ -687 +687 @@
+										// FIX: esc_html( $role_key )   /* or esc_attr / wp_kses_post depending on context */
 										<option value='<?php echo esc_attr( $role_key ); ?>' <?php echo esc_attr( $selected ); ?>><?php echo esc_html( $role_label ); ?></option>
```

### ⚫ XSS — `includes/admin/settings/class-ur-users-list-table.php:787` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-users-list-table.php
+++ b/includes/admin/settings/class-ur-users-list-table.php
@@ -787 +787 @@
+				// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/admin/settings/class-ur-users-list-table.php:790` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-users-list-table.php
+++ b/includes/admin/settings/class-ur-users-list-table.php
@@ -790 +790 @@
+				// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/admin/settings/class-ur-users-list-table.php:793` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-users-list-table.php
+++ b/includes/admin/settings/class-ur-users-list-table.php
@@ -793 +793 @@
+				// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `includes/admin/settings/class-ur-users-list-table.php:796` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-users-list-table.php
+++ b/includes/admin/settings/class-ur-users-list-table.php
@@ -796 +796 @@
+				// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ XSS — `includes/admin/settings/class-ur-users-menu.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-users-menu.php
+++ b/includes/admin/settings/class-ur-users-menu.php
@@ -389 +389 @@
+							// FIX: esc_html( $_REQUEST['role'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="role" value="<?php echo esc_attr( $_REQUEST['role'] ); ?>" />
```

### ⚫ XSS — `includes/admin/settings/class-ur-users-menu.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-ur-users-menu.php
+++ b/includes/admin/settings/class-ur-users-menu.php
@@ -399 +399 @@
+						// FIX: esc_html( $_REQUEST['role'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="role" value="<?php echo esc_attr( $_REQUEST['role'] ); ?>" />
```

### ⚫ XSS — `includes/admin/views/html-admin-page-forms.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-page-forms.php
+++ b/includes/admin/views/html-admin-page-forms.php
@@ -60 +60 @@
+				// FIX: esc_html( $_GET['edit-registration'] )   /* or esc_attr / wp_kses_post depending on context */
 				<button name="embed_form" data-form_id="<?php echo esc_html( isset( $_GET['edit-registration'] ) ? absint( sanitize_text_field( wp_unslash( $_GET['edit-registration'] ) ) ) : 0 ); ?>" class="button button-large ur-embed-form-button" type="button" value="<?php esc_attr_e( 'Embed', 'user-registration' ); ?>"><?php esc_html_e( 'Embed', 'user-registration' ); ?></button>
```

### ⚫ SQLI — `includes/class-ur-smart-tags.php:1414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-ur-smart-tags.php
+++ b/includes/class-ur-smart-tags.php
@@ -1414 +1414 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $order_detail )   /* never interpolate raw */
 			$order_detail   = $wpdb->get_row( $wpdb->prepare( "SELECT ID, item_id, updated_at, status  FROM {$wpdb->prefix}ur_membership_orders WHERE user_id=%d AND transaction_id=%s", get_current_user_id(), $transaction_id ), ARRAY_A );
```

### ⚫ DESERIALIZE — `includes/functions-ur-core.php:2428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions-ur-core.php
+++ b/includes/functions-ur-core.php
@@ -2428 +2428 @@
+				// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 				$value = unserialize( $value, array( 'allowed_classes' => false ) ); //phpcs:ignore.
```

### ⚫ XSS — `modules/membership/includes/Admin/Members/MembersListTable.php:286` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Members/MembersListTable.php
+++ b/modules/membership/includes/Admin/Members/MembersListTable.php
@@ -286 +286 @@
+				// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="orderby" value="' . esc_attr( wp_unslash( $_REQUEST['orderby'] ) ) . '" />';
```

### ⚫ XSS — `modules/membership/includes/Admin/Members/MembersListTable.php:289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Members/MembersListTable.php
+++ b/modules/membership/includes/Admin/Members/MembersListTable.php
@@ -289 +289 @@
+				// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="order" value="' . esc_attr( wp_unslash( $_REQUEST['order'] ) ) . '" />';
```

### ⚫ XSS — `modules/membership/includes/Admin/Members/MembersListTable.php:317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Members/MembersListTable.php
+++ b/modules/membership/includes/Admin/Members/MembersListTable.php
@@ -317 +317 @@
+							// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 							value='<?php echo esc_attr( $id ); ?>' <?php echo esc_attr( $selected ); ?>><?php echo esc_html( $form ); ?></option>
```

### ⚫ XSS — `modules/membership/includes/Admin/Views/member-create.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/member-create.php
+++ b/modules/membership/includes/Admin/Views/member-create.php
@@ -22 +22 @@
+						// FIX: esc_html( $_GET['member_id'] )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo isset( $_GET['member_id'] ) ? esc_html_e( 'Editing Member @', 'user-registration' ) . ( ! empty( $member ) ? $member->user_login : '' ) : esc_html_e( 'Create New Member', 'user-registration' ); ?>
```

### ⚫ XSS — `modules/membership/includes/Admin/Views/membership-groups-create.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Admin/Views/membership-groups-create.php
+++ b/modules/membership/includes/Admin/Views/membership-groups-create.php
@@ -41 +41 @@
+						// FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo isset( $_GET['post_id'] ) ? esc_html_e( 'Edit Membership Group', 'user-registration' ) : esc_html_e( 'Create New Membership Group', 'user-registration' ); ?>
```

### ⚫ XSS — `modules/membership/includes/Templates/membership-registration-form.php:230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Templates/membership-registration-form.php
+++ b/modules/membership/includes/Templates/membership-registration-form.php
@@ -230 +230 @@
+							// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 							echo isset( $_GET['action'] ) && 'upgrade' === $_GET['action'] && $membership['amount'] > $membership['calculated_amount'] ? 'data-urm-upgrade-type="' . esc_attr__( 'Prorated', 'user-registration' ) . '"' : '';
```

### ⚫ XSS — `modules/membership/includes/Templates/membership-registration-form.php:666` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Templates/membership-registration-form.php
+++ b/modules/membership/includes/Templates/membership-registration-form.php
@@ -666 +666 @@
+				// FIX: esc_html( $fetched_data['current_subscription_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				data-current-subscription-id="<?php echo esc_attr( $fetched_data['current_subscription_id'] ); ?>"
```

### ⚫ XSS — `modules/membership/includes/Templates/membership-registration-form.php:667` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/membership/includes/Templates/membership-registration-form.php
+++ b/modules/membership/includes/Templates/membership-registration-form.php
@@ -667 +667 @@
+				// FIX: esc_html( $fetched_data['current_membership_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				data-current-membership-id="<?php echo esc_attr( $fetched_data['current_membership_id'] ); ?>"/>
```

### ⚫ XSS — `modules/payment-history/Admin/OrdersListTable.php:601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/payment-history/Admin/OrdersListTable.php
+++ b/modules/payment-history/Admin/OrdersListTable.php
@@ -601 +601 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<option value='<?php echo esc_attr( $id ); ?>' <?php echo esc_attr( $selected ); ?>>
```

### ⚫ XSS — `modules/payment-history/Admin/OrdersListTable.php:617` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/payment-history/Admin/OrdersListTable.php
+++ b/modules/payment-history/Admin/OrdersListTable.php
@@ -617 +617 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<option value='<?php echo esc_attr( $id ); ?>' <?php echo esc_attr( $selected ); ?>>
```

### ⚫ XSS — `modules/payment-history/Admin/OrdersListTable.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/payment-history/Admin/OrdersListTable.php
+++ b/modules/payment-history/Admin/OrdersListTable.php
@@ -634 +634 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<option value='<?php echo esc_attr( $id ); ?>' <?php echo esc_attr( $selected ); ?>>
```

### ⚫ XSS — `modules/payment-history/Admin/OrdersListTable.php:648` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/payment-history/Admin/OrdersListTable.php
+++ b/modules/payment-history/Admin/OrdersListTable.php
@@ -648 +648 @@
+				// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 				<option value='<?php echo esc_attr( $status ); ?>' <?php echo esc_attr( $selected ); ?>>
```

### ⚫ XSS — `modules/payment-history/Orders.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/payment-history/Orders.php
+++ b/modules/payment-history/Orders.php
@@ -222 +222 @@
+		// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		class="<?php echo esc_attr( ( $_GET['page'] == $this->page ) ? 'row-title' : '' ); ?>"
```

### ⚫ XSS — `modules/payment-history/Orders.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/payment-history/Orders.php
+++ b/modules/payment-history/Orders.php
@@ -241 +241 @@
+		// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="action" value="<?php echo isset( $_GET['action'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['action'] ) ) ) : ''; ?>" />
```

### ⚫ XSS — `modules/payment-history/Views/header.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/payment-history/Views/header.php
+++ b/modules/payment-history/Views/header.php
@@ -7 +7 @@
+	   // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 	   class="<?php echo esc_attr( ( $_GET['page'] == $this->page ) ? 'row-title' : '' ) ?>"
```

### ⚫ XSS — `modules/payment-history/Views/orders-create.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/payment-history/Views/orders-create.php
+++ b/modules/payment-history/Views/orders-create.php
@@ -13 +13 @@
+						// FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 						<?php echo isset( $_GET['post_id'] ) ? esc_html_e( 'Edit Payment', 'user-registration' ) : esc_html_e( 'Add New Payment', 'user-registration' ); ?>
```

### ⚫ XSS — `templates/myaccount/form-login.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/myaccount/form-login.php
+++ b/templates/myaccount/form-login.php
@@ -195 +195 @@
+							   // FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
 							   value="<?php echo ( ! empty( $_POST['username'] ) ) ? esc_attr( wp_unslash( sanitize_text_field( $_POST['username'] ) ) ) : ''; // phpcs:ignore ?>"
```

---

```
======================================
Round Summary

Target:          user-registration
Version:         5.2.5
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      31  FalsePositives(x-verified): 44
Root Cause:      $form_datas_obj = json_decode( file_get_contents( $_FILES['jsonfile']['tmp_name'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
