# Vulnerability Scan Report — `give` v4.18.0.1

- Generated: 2026-10-06 22:42:25Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4b510270b93c06fa13444ae1c89b5d2eb6eb73f5fafc3a34f71c02bf62f197a8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 26 |
| 🟡 likely_true_positive_semgrep | 7 |
| 🔶 axis_review | 33 |
| 🟣 authz_review | 4 |
| 🧭 sweep_review | 2 |
| 🟢 likely_true_positive_dataflow | 21 |
| 🔵 inconclusive_authgated | 10 |
| 🟣 authz_review | 4 |
| ⚪ needs_review | 50 |
| ⚫ likely_false_positive | 55 |

> Knowledge base has 305 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/donors/class-donor-table.php:112` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/donors/class-donor-table.php
+++ b/includes/admin/donors/class-donor-table.php
@@ -112 +112 @@
+					   // FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
 					   value="<?php echo $start_date ? date_i18n( give_date_format(), $start_date ) : ''; ?>"
```

### 🟠 XSS — `includes/admin/donors/class-donor-table.php:113` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/donors/class-donor-table.php
+++ b/includes/admin/donors/class-donor-table.php
@@ -113 +113 @@
+					   // FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
 					   data-standard-date="<?php echo $start_date ? date( 'Y-m-d', $start_date ) : $start_date; ?>"
```

### 🟠 XSS — `includes/admin/donors/class-donor-table.php:124` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/donors/class-donor-table.php
+++ b/includes/admin/donors/class-donor-table.php
@@ -124 +124 @@
+					   // FIX: esc_html( $end_date )   /* or esc_attr / wp_kses_post depending on context */
 					   value="<?php echo $end_date ? date_i18n( give_date_format(), $end_date ) : ''; ?>"
```

### 🟠 XSS — `includes/admin/donors/class-donor-table.php:125` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/donors/class-donor-table.php
+++ b/includes/admin/donors/class-donor-table.php
@@ -125 +125 @@
+					   // FIX: esc_html( $end_date )   /* or esc_attr / wp_kses_post depending on context */
 					   data-standard-date="<?php echo $end_date ? date( 'Y-m-d', $end_date ) : $end_date; ?>"
```

### 🟠 XSS — `includes/admin/forms/dashboard-columns.php:520` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/dashboard-columns.php
+++ b/includes/admin/forms/dashboard-columns.php
@@ -520 +520 @@
+					   // FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
 					   value="<?php echo $start_date ? date_i18n( give_date_format(), $start_date ) : ''; ?>"
```

### 🟠 XSS — `includes/admin/forms/dashboard-columns.php:521` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/dashboard-columns.php
+++ b/includes/admin/forms/dashboard-columns.php
@@ -521 +521 @@
+					   // FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
 					   data-standard-date="<?php echo $start_date ? date( 'Y-m-d', $start_date ) : $start_date; ?>"
```

### 🟠 XSS — `includes/admin/forms/dashboard-columns.php:532` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/dashboard-columns.php
+++ b/includes/admin/forms/dashboard-columns.php
@@ -532 +532 @@
+					   // FIX: esc_html( $end_date )   /* or esc_attr / wp_kses_post depending on context */
 					   value="<?php echo $end_date ? date_i18n( give_date_format(), $end_date ) : ''; ?>"
```

### 🟠 XSS — `includes/admin/forms/dashboard-columns.php:533` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/dashboard-columns.php
+++ b/includes/admin/forms/dashboard-columns.php
@@ -533 +533 @@
+					   // FIX: esc_html( $end_date )   /* or esc_attr / wp_kses_post depending on context */
 					   data-standard-date="<?php echo $end_date ? date( 'Y-m-d', $end_date ) : $end_date; ?>"
```

### 🟠 XSS — `includes/admin/payments/class-payments-table.php:176` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/payments/class-payments-table.php
+++ b/includes/admin/payments/class-payments-table.php
@@ -176 +176 @@
+						   // FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
 						   value="<?php echo $start_date ? date_i18n( give_date_format(), $start_date ) : ''; ?>"
```

### 🟠 XSS — `includes/admin/payments/class-payments-table.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/payments/class-payments-table.php
+++ b/includes/admin/payments/class-payments-table.php
@@ -177 +177 @@
+						   // FIX: esc_html( $start_date )   /* or esc_attr / wp_kses_post depending on context */
 						   data-standard-date="<?php echo $start_date ? date( 'Y-m-d', $start_date ) : $start_date; ?>"
```

### 🟠 XSS — `includes/admin/payments/class-payments-table.php:188` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/payments/class-payments-table.php
+++ b/includes/admin/payments/class-payments-table.php
@@ -188 +188 @@
+						   // FIX: esc_html( $end_date )   /* or esc_attr / wp_kses_post depending on context */
 						   value="<?php echo $end_date ? date_i18n( give_date_format(), $end_date ) : ''; ?>"
```

### 🟠 XSS — `includes/admin/payments/class-payments-table.php:189` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/payments/class-payments-table.php
+++ b/includes/admin/payments/class-payments-table.php
@@ -189 +189 @@
+						   // FIX: esc_html( $end_date )   /* or esc_attr / wp_kses_post depending on context */
 						   data-standard-date="<?php echo $end_date ? date( 'Y-m-d', $end_date ) : $end_date; ?>"
```

### 🟠 FILE_UPLOAD — `includes/admin/tools/import/class-give-import-core-settings.php:466` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-core-settings.php
+++ b/includes/admin/tools/import/class-give-import-core-settings.php
@@ -466 +466 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$upload = wp_handle_upload( $_FILES['json'], array( 'test_form' => false ) );
```

### 🟠 XSS — `includes/ajax-functions.php:805` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ajax-functions.php
+++ b/includes/ajax-functions.php
@@ -805 +805 @@
+// FIX: esc_html( $msg )   /* or esc_attr / wp_kses_post depending on context */
 echo "$msg<br><br><code>Error: {$response->get_error_message()}</code>";
```

### 🟠 XSS — `includes/ajax-functions.php:819` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/ajax-functions.php
+++ b/includes/ajax-functions.php
@@ -819 +819 @@
+// FIX: esc_html( $changelog )   /* or esc_attr / wp_kses_post depending on context */
 echo give_get_format_md( $changelog );
```

### 🟠 OPEN_REDIRECT — `includes/forms/functions.php:167` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/forms/functions.php
+++ b/includes/forms/functions.php
@@ -167 +167 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 	wp_redirect( apply_filters( 'give_success_page_redirect', $redirect, $gateway, $query_string ) );
```

### 🟠 XSS — `includes/forms/template.php:1051` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1051 +1051 @@
+				// FIX: esc_html( $_POST['give_comment'] )   /* or esc_attr / wp_kses_post depending on context */
 				><?php echo isset( $_POST['give_comment'] ) ? give_clean( $_POST['give_comment'] ) : ''; ?></textarea>
```

### 🟠 XSS — `includes/forms/template.php:1643` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1643 +1643 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="give-input<?php echo ( give_logged_in_only( $form_id ) ) ? ' required' : ''; ?>"
```

### 🟠 XSS — `includes/forms/template.php:1646` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1646 +1646 @@
+					   // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 					   placeholder="<?php _e( 'Your username or email', 'give' ); ?>"<?php echo ( give_logged_in_only( $form_id ) ) ? ' required aria-required="true" ' : ''; ?>/>
```

### 🟠 XSS — `includes/forms/template.php:1657` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1657 +1657 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="give-input<?php echo ( give_logged_in_only( $form_id ) ) ? ' required' : ''; ?>"
```

### 🟠 XSS — `includes/forms/template.php:1659` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1659 +1659 @@
+					   // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 					   placeholder="<?php _e( 'Your password', 'give' ); ?>"<?php echo ( give_logged_in_only( $form_id ) ) ? ' required aria-required="true" ' : ''; ?>/>
```

### 🟠 XSS — `includes/forms/template.php:1959` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1959 +1959 @@
+// FIX: esc_html( $total )   /* or esc_attr / wp_kses_post depending on context */
 data-total="<?php echo give_format_amount( $total, [ 'sanitize' => false ] ); ?>">
```

### 🟠 AUTH_BYPASS — `src/DonorDashboards/Tabs/EditProfileTab/PasswordRoute.php:80` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_set_password`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_set_password with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_password

**Suggested fix (diff):**

```diff
--- a/src/DonorDashboards/Tabs/EditProfileTab/PasswordRoute.php
+++ b/src/DonorDashboards/Tabs/EditProfileTab/PasswordRoute.php
@@ -80 +80 @@
+        // FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
         wp_set_password($newPassword, $donor->userId);
```

### 🟠 OPEN_REDIRECT — `src/FormBuilder/Routes/CreateFormRoute.php:35` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/FormBuilder/Routes/CreateFormRoute.php
+++ b/src/FormBuilder/Routes/CreateFormRoute.php
@@ -35 +35 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $locale, home_url() ) )
                 wp_redirect(FormBuilderRouteBuilder::makeCreateFormRoute($locale)->getUrl());
```

### 🟠 OPEN_REDIRECT — `src/FormBuilder/Routes/CreateFormRoute.php:58` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/FormBuilder/Routes/CreateFormRoute.php
+++ b/src/FormBuilder/Routes/CreateFormRoute.php
@@ -58 +58 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $form, home_url() ) )
                 wp_redirect(FormBuilderRouteBuilder::makeEditFormRoute($form->id, $locale)->getUrl());
```

### 🟠 OPEN_REDIRECT — `src/FormBuilder/Routes/EditFormRoute.php:29` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/FormBuilder/Routes/EditFormRoute.php
+++ b/src/FormBuilder/Routes/EditFormRoute.php
@@ -29 +29 @@
+                    // FIX: wp_safe_redirect( wp_validate_redirect( $post, home_url() ) )
                     wp_redirect(FormBuilderRouteBuilder::makeEditFormRoute($post->ID, $locale)->getUrl());
```

### 🟡 XSS — `includes/admin/emails/class-donor-register-email.php:201` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/emails/class-donor-register-email.php
+++ b/includes/admin/emails/class-donor-register-email.php
@@ -201 +201 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo Give()->html->select(
```

### 🟡 XSS — `includes/admin/emails/class-new-donor-register-email.php:211` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/emails/class-new-donor-register-email.php
+++ b/includes/admin/emails/class-new-donor-register-email.php
@@ -211 +211 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo Give()->html->select(
```

### 🟡 SSRF — `includes/admin/plugins.php:561` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/plugins.php
+++ b/includes/admin/plugins.php
@@ -561 +561 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 SSRF — `includes/login-register.php:353` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/login-register.php
+++ b/includes/login-register.php
@@ -353 +353 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(
```

### 🟡 SQLI — `src/Log/LogRepository.php:177` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Log/LogRepository.php
+++ b/src/Log/LogRepository.php
@@ -177 +177 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = DB::get_results($query);
```

### 🟡 SQLI — `src/Log/LogRepository.php:419` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Log/LogRepository.php
+++ b/src/Log/LogRepository.php
@@ -419 +419 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $query )   /* never interpolate raw */
 return DB::get_var($query);
```

### 🟡 XSS — `src/PaymentGateways/Gateways/Stripe/Helpers/CheckoutHelper.php:86` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/PaymentGateways/Gateways/Stripe/Helpers/CheckoutHelper.php
+++ b/src/PaymentGateways/Gateways/Stripe/Helpers/CheckoutHelper.php
@@ -86 +86 @@
+// FIX: esc_html( $session_id )   /* or esc_attr / wp_kses_post depending on context */
 sessionId: '<?php echo $session_id; ?>'
```

### 🟢 OPTIONS_WRITE — `includes/admin/admin-actions.php:1029` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/admin-actions.php
+++ b/includes/admin/admin-actions.php
@@ -1029 +1029 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'give_settings', $json_to_array, false );
```

### 🟢 XSS — `includes/admin/forms/class-metabox-form-data.php:814` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/class-metabox-form-data.php
+++ b/includes/admin/forms/class-metabox-form-data.php
@@ -814 +814 @@
+// FIX: esc_html( $form_data_tab['id'] )   /* or esc_attr / wp_kses_post depending on context */
 <li class="<?php echo "{$form_data_tab['id']}_tab" . ( $is_active ? ' active' : '' ) . ( $this->has_sub_tab( $form_data_tab ) ? ' has-sub-fields' : '' ); ?>">
```

### 🟢 XSS — `includes/admin/forms/class-metabox-form-data.php:852` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/class-metabox-form-data.php
+++ b/includes/admin/forms/class-metabox-form-data.php
@@ -852 +852 @@
+// FIX: esc_html( $is_active )   /* or esc_attr / wp_kses_post depending on context */
 class="panel give_options_panel<?php echo( $is_active ? ' active' : '' ); ?>">
```

### 🟢 XSS — `includes/admin/reports/graphing.php:468` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $form_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/graphing.php
+++ b/includes/admin/reports/graphing.php
@@ -468 +468 @@
+// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo give_currency_filter( give_format_amount( give_get_average_monthly_form_earnings( $form_id ), [ 'sanitize' => false ] ) ); ?></td>
```

### 🟢 OPTIONS_WRITE — `includes/admin/tools/data/class-give-tools-delete-import-donors.php:537` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/data/class-give-tools-delete-import-donors.php
+++ b/includes/admin/tools/data/class-give-tools-delete-import-donors.php
@@ -537 +537 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $key, $value, false );
```

### 🟢 OPTIONS_WRITE — `includes/admin/tools/data/class-give-tools-delete-test-donors.php:433` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/data/class-give-tools-delete-test-donors.php
+++ b/includes/admin/tools/data/class-give-tools-delete-test-donors.php
@@ -433 +433 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $key, $value, false );
```

### 🟢 XSS — `includes/class-give-license-handler.php:815` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $plugin)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-give-license-handler.php
+++ b/includes/class-give-license-handler.php
@@ -815 +815 @@
+// FIX: esc_html( $license )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo self::html_license_row( $license, $plugin ); ?>
```

### 🟢 XSS — `includes/class-give-license-handler.php:910` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $license/$plugin)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-give-license-handler.php
+++ b/includes/class-give-license-handler.php
@@ -910 +910 @@
+// FIX: esc_html( $license_key )   /* or esc_attr / wp_kses_post depending on context */
 <div class="give-license__key<?php echo $license_key ? ' give-has-license-key' : ''; ?>">
```

### 🟢 XSS — `includes/class-give-license-handler.php:915` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $license/$plugin)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-give-license-handler.php
+++ b/includes/class-give-license-handler.php
@@ -915 +915 @@
+// FIX: esc_html( $addon_dir )   /* or esc_attr / wp_kses_post depending on context */
 <button class="give-button__license-activate button-primary" data-addon="<?php echo $addon_dir; ?>">
```

### 🟢 XSS — `includes/class-give-license-handler.php:919` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $license/$plugin)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-give-license-handler.php
+++ b/includes/class-give-license-handler.php
@@ -919 +919 @@
+// FIX: esc_html( $addon_dir )   /* or esc_attr / wp_kses_post depending on context */
 <button class="give-button__license-reactivate button-primary" data-addon="<?php echo $addon_dir; ?>" data-license="<?php echo $license['license_key']; ?>">
```

### 🟢 XSS — `includes/class-give-license-handler.php:939` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $license/$plugin)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-give-license-handler.php
+++ b/includes/class-give-license-handler.php
@@ -939 +939 @@
+// FIX: esc_html( $license_key )   /* or esc_attr / wp_kses_post depending on context */
 echo $license_key && ! $license_is_inactive
```

### 🟢 XSS — `includes/class-give-license-handler.php:1076` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $plugin)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-give-license-handler.php
+++ b/includes/class-give-license-handler.php
@@ -1076 +1076 @@
+// FIX: esc_html( $plugin['Name'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $plugin['Name']; ?>
```

### 🟢 XSS — `includes/filters.php:160` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/filters.php
+++ b/includes/filters.php
@@ -160 +160 @@
+// FIX: esc_html( $args )   /* or esc_attr / wp_kses_post depending on context */
 print_r( $args, true ),
```

### 🟢 AUTH_BYPASS — `includes/login-register.php:198` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_set_auth_cookie`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [interprocedural (param $user_id/$user_login/$user_pass)]: taint reaches wp_set_auth_cookie

**Suggested fix (diff):**

```diff
--- a/includes/login-register.php
+++ b/includes/login-register.php
@@ -198 +198 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 wp_set_auth_cookie( $user_id );
```

### 🟢 LFI — `includes/misc-functions.php:1556` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_name)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/misc-functions.php
+++ b/includes/misc-functions.php
@@ -1556 +1556 @@
+// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 $file_contents = file_get_contents( $file_path );
```

### 🟢 OPTIONS_WRITE — `includes/setting-functions.php:56` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key/$value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/setting-functions.php
+++ b/includes/setting-functions.php
@@ -56 +56 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $did_update      = update_option( 'give_settings', $options, false );
```

### 🟢 OPTIONS_WRITE — `includes/setting-functions.php:95` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $key); second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/setting-functions.php
+++ b/includes/setting-functions.php
@@ -95 +95 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $did_update = update_option( 'give_settings', $options, false );
```

### 🟢 HEADER_INJECTION — `src/API/REST/V3/Routes/Donations/DonationController.php:250` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/API/REST/V3/Routes/Donations/DonationController.php
+++ b/src/API/REST/V3/Routes/Donations/DonationController.php
@@ -250 +250 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('X-WP-Total', $totalDonations);
```

### 🟢 HEADER_INJECTION — `src/API/REST/V3/Routes/Donations/DonationNotesController.php:118` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/API/REST/V3/Routes/Donations/DonationNotesController.php
+++ b/src/API/REST/V3/Routes/Donations/DonationNotesController.php
@@ -118 +118 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('X-WP-Total', $totalNotes);
```

### 🟢 HEADER_INJECTION — `src/API/REST/V3/Routes/Subscriptions/SubscriptionNotesController.php:123` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/API/REST/V3/Routes/Subscriptions/SubscriptionNotesController.php
+++ b/src/API/REST/V3/Routes/Subscriptions/SubscriptionNotesController.php
@@ -123 +123 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('X-WP-Total', $totalNotes);
```

### 🟢 HEADER_INJECTION — `src/API/REST/V3/Support/Headers.php:39` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $perPage/$response/$routeBase/$totalItems)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/src/API/REST/V3/Support/Headers.php
+++ b/src/API/REST/V3/Support/Headers.php
@@ -39 +39 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('X-WP-Total', $totalItems);
```

### 🔵 PLUGIN_INSTALL — `includes/admin/add-ons/actions.php:93` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `install_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches install_plugin, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/add-ons/actions.php
+++ b/includes/admin/add-ons/actions.php
@@ -93 +93 @@
+	// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 	$result = $upgrader->install( $_FILES['file']['tmp_name'] );
```

### 🔵 PLUGIN_INSTALL — `includes/admin/add-ons/actions.php:447` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches activate_plugin, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/add-ons/actions.php
+++ b/includes/admin/add-ons/actions.php
@@ -447 +447 @@
+	// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 	$status = activate_plugin( $plugin_path );
```

### 🔵 FILE_DELETE — `includes/admin/tools/import/class-give-import-donations.php:244` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-donations.php
+++ b/includes/admin/tools/import/class-give-import-donations.php
@@ -244 +244 @@
+				// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 				wp_delete_attachment( $csv, true );
```

### 🔵 FILE_DELETE — `includes/admin/tools/import/class-give-import-subscriptions.php:217` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-subscriptions.php
+++ b/includes/admin/tools/import/class-give-import-subscriptions.php
@@ -217 +217 @@
+                // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
                 wp_delete_attachment($csv, true);
```

### 🔵 SSRF — `includes/ajax-functions.php:802` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/ajax-functions.php
+++ b/includes/ajax-functions.php
@@ -802 +802 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $url );
```

### 🔵 XSS — `includes/forms/template.php:1890` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1890 +1890 @@
+		// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="give_terms" class="give_terms-<?php echo $form_id; ?>" style="display:none;">
```

### 🔵 XSS — `includes/forms/template.php:1909` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1909 +1909 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" class="give_terms_links give_terms_links-<?php echo $form_id; ?>" role="button"
```

### 🔵 XSS — `includes/forms/template.php:1911` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1911 +1911 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="#" class="give_terms_links give_terms_links-<?php echo $form_id; ?>" role="button"
```

### 🔵 XSS — `includes/forms/template.php:1916` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1916 +1916 @@
+			   // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			   id="give_agree_to_terms-<?php echo $form_id; ?>" value="1" required aria-required="true"/>
```

### 🔵 XSS — `includes/forms/template.php:1917` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1917 +1917 @@
+		// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 		<label for="give_agree_to_terms-<?php echo $form_id; ?>"><?php echo $label; ?></label>
```

### ⚪ XSS — `includes/admin/emails/class-email-notifications.php:305` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/emails/class-email-notifications.php
+++ b/includes/admin/emails/class-email-notifications.php
@@ -305 +305 @@
+				// FIX: esc_html( $email_type )   /* or esc_attr / wp_kses_post depending on context */
 				echo apply_filters( "give_{$email_type}_email_preview_message", $email_message, $email_preview_data, $email );
```

### ⚪ HEADER_INJECTION — `includes/class-give-email-access.php:263` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-give-email-access.php
+++ b/includes/class-give-email-access.php
@@ -263 +263 @@
+			// FIX: strip CR/LF and sanitize before header( $token )
 			@setcookie( 'give_nl', $token, $lifetime, COOKIEPATH, COOKIE_DOMAIN, false );
```

### ⚪ XSS — `includes/forms/template.php:350` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -350 +350 @@
+		// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="give-checkout-login-register-<?php echo $form_id; ?>">
```

### ⚪ XSS — `includes/forms/template.php:363` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -363 +363 @@
+		// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="give-checkout-login-register-<?php echo $form_id; ?>">
```

### ⚪ XSS — `includes/forms/template.php:666` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -666 +666 @@
+	// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 	echo apply_filters( 'give_form_level_output', $output, $form_id );
```

### ⚪ XSS — `includes/forms/template.php:706` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -706 +706 @@
+	// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 	echo apply_filters( 'give_display_checkout_button', $output, $form_id, $args );
```

### ⚪ XSS — `includes/forms/template.php:739` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -739 +739 @@
+	// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 	echo apply_filters( 'give_display_checkout_button', $output, $form_id, $args );
```

### ⚪ XSS — `includes/forms/template.php:802` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -802 +802 @@
+                    // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
                     echo(give_field_is_required('give_title', $form_id) ? ' required aria-required="true" ' : ''); ?>
```

### ⚪ XSS — `includes/forms/template.php:842` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -842 +842 @@
+                // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
                 echo(give_field_is_required('give_first', $form_id) ? ' required aria-required="true" ' : ''); ?>
```

### ⚪ XSS — `includes/forms/template.php:862` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -862 +862 @@
+                // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
                 echo(give_field_is_required('give_last', $form_id) ? ' required' : ''); ?>"
```

### ⚪ XSS — `includes/forms/template.php:872` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -872 +872 @@
+                // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
                 echo(give_field_is_required('give_last', $form_id) ? ' required aria-required="true" ' : ''); ?>
```

### ⚪ XSS — `includes/forms/template.php:986` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -986 +986 @@
+                // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
                 echo(give_field_is_required('give_email', $form_id) ? ' required aria-required="true" ' : ''); ?>
```

### ⚪ XSS — `includes/forms/template.php:1000` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1000 +1000 @@
+                        // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
                         echo(give_field_is_required('give_anonymous_donation', $form_id) ? ' required' : ''); ?>"
```

### ⚪ XSS — `includes/forms/template.php:1046` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1046 +1046 @@
+					// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 					class="give-input<?php echo( give_field_is_required( 'give_comment', $form_id ) ? ' required' : '' ); ?>"
```

### ⚪ XSS — `includes/forms/template.php:1050` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1050 +1050 @@
+					// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo( give_field_is_required( 'give_comment', $form_id ) ? ' required aria-required="true" ' : '' ); ?>
```

### ⚪ XSS — `includes/forms/template.php:1104` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1104 +1104 @@
+	// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 	<fieldset id="give_cc_fields-<?php echo $form_id; ?>" class="give-do-validate">
```

### ⚪ XSS — `includes/forms/template.php:1107` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1107 +1107 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="give_secure_site_wrapper-<?php echo $form_id; ?>">
```

### ⚪ XSS — `includes/forms/template.php:1112` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1112 +1112 @@
+		// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 		<p id="give-card-number-wrap-<?php echo $form_id; ?>" class="form-row form-row-two-thirds form-row-responsive">
```

### ⚪ XSS — `includes/forms/template.php:1113` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1113 +1113 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<label for="card_number-<?php echo $form_id; ?>" class="give-label">
```

### ⚪ XSS — `includes/forms/template.php:1120` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1120 +1120 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="tel" autocomplete="off" name="card_number" id="card_number-<?php echo $form_id; ?>"
```

### ⚪ XSS — `includes/forms/template.php:1125` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1125 +1125 @@
+		// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 		<p id="give-card-cvc-wrap-<?php echo $form_id; ?>" class="form-row form-row-one-third form-row-responsive">
```

### ⚪ XSS — `includes/forms/template.php:1126` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1126 +1126 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<label for="card_cvc-<?php echo $form_id; ?>" class="give-label">
```

### ⚪ XSS — `includes/forms/template.php:1132` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1132 +1132 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="tel" size="4" autocomplete="off" name="card_cvc" id="card_cvc-<?php echo $form_id; ?>"
```

### ⚪ XSS — `includes/forms/template.php:1137` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1137 +1137 @@
+		// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 		<p id="give-card-name-wrap-<?php echo $form_id; ?>" class="form-row form-row-two-thirds form-row-responsive">
```

### ⚪ XSS — `includes/forms/template.php:1138` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1138 +1138 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<label for="card_name-<?php echo $form_id; ?>" class="give-label">
```

### ⚪ XSS — `includes/forms/template.php:1144` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1144 +1144 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" autocomplete="off" name="card_name" id="card_name-<?php echo $form_id; ?>"
```

### ⚪ XSS — `includes/forms/template.php:1159` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1159 +1159 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<label for="card_expiry-<?php echo $form_id; ?>" class="give-label">
```

### ⚪ XSS — `includes/forms/template.php:1165` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1165 +1165 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" id="card_exp_month-<?php echo $form_id; ?>" name="card_exp_month"
```

### ⚪ XSS — `includes/forms/template.php:1167` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1167 +1167 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" id="card_exp_year-<?php echo $form_id; ?>" name="card_exp_year"
```

### ⚪ XSS — `includes/forms/template.php:1170` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1170 +1170 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="tel" autocomplete="off" name="card_expiry" id="card_expiry-<?php echo $form_id; ?>"
```

### ⚪ XSS — `includes/forms/template.php:1271` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1271 +1271 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				class="billing-country billing_country give-select<?php echo( give_field_is_required( 'billing_country', $form_id ) ? ' required' : '' ); ?>"
```

### ⚪ XSS — `includes/forms/template.php:1272` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1272 +1272 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<?php echo( give_field_is_required( 'billing_country', $form_id ) ? ' required aria-required="true" ' : '' ); ?>
```

### ⚪ XSS — `includes/forms/template.php:1298` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1298 +1298 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				class="card-address give-input<?php echo( give_field_is_required( 'card_address', $form_id ) ? ' required' : '' ); ?>"
```

### ⚪ XSS — `includes/forms/template.php:1301` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1301 +1301 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<?php echo( give_field_is_required( 'card_address', $form_id ) ? '  required aria-required="true" ' : '' ); ?>
```

### ⚪ XSS — `includes/forms/template.php:1319` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1319 +1319 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				class="card-address-2 give-input<?php echo( give_field_is_required( 'card_address_2', $form_id ) ? ' required' : '' ); ?>"
```

### ⚪ XSS — `includes/forms/template.php:1322` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1322 +1322 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<?php echo( give_field_is_required( 'card_address_2', $form_id ) ? ' required aria-required="true" ' : '' ); ?>
```

### ⚪ XSS — `includes/forms/template.php:1339` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1339 +1339 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				class="card-city give-input<?php echo( give_field_is_required( 'card_city', $form_id ) ? ' required' : '' ); ?>"
```

### ⚪ XSS — `includes/forms/template.php:1342` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1342 +1342 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<?php echo( give_field_is_required( 'card_city', $form_id ) && $city_required ? ' required aria-required="true" ' : '' ); ?>
```

### ⚪ XSS — `includes/forms/template.php:1466` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1466 +1466 @@
+	// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 	<fieldset id="give-register-fields-<?php echo $form_id; ?>">
```

### ⚪ XSS — `includes/forms/template.php:1479` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1479 +1479 @@
+		// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 		<fieldset id="give-register-account-fields-<?php echo $form_id; ?>">
```

### ⚪ XSS — `includes/forms/template.php:1508` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1508 +1508 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<label for="give-create-account-<?php echo $form_id; ?>">
```

### ⚪ XSS — `includes/forms/template.php:1509` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1509 +1509 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="checkbox" id="give-create-account-<?php echo $form_id; ?>" name="give_create_account" class="give-input" value="on" />
```

### ⚪ XSS — `includes/forms/template.php:1516` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1516 +1516 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" id="give-create-account-<?php echo $form_id; ?>" name="give_create_account" class="give-input" value="on" checked />
```

### ⚪ XSS — `includes/forms/template.php:2009` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -2009 +2009 @@
+		// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 		echo give_get_donation_form_submit_button( $form_id, $args );
```

### ⚪ XSS — `includes/forms/template.php:2079` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -2079 +2079 @@
+	// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 	echo apply_filters( 'give_goal_output', ob_get_clean(), $form_id, $args );
```

### ⚪ XSS — `includes/forms/template.php:2228` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -2228 +2228 @@
+	// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 	echo apply_filters( 'give_form_content_output', $output, $form_id, $args );
```

### ⚪ XSS — `includes/forms/template.php:2260` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -2260 +2260 @@
+	// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="give-gateway" value="<?php echo give_get_chosen_gateway( $form_id ); ?>"/>
```

### ⚪ XSS — `src/PaymentGateways/Stripe/Admin/AccountManagerSettingField.php:502` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PaymentGateways/Stripe/Admin/AccountManagerSettingField.php
+++ b/src/PaymentGateways/Stripe/Admin/AccountManagerSettingField.php
@@ -502 +502 @@
+            // FIX: esc_html( $can_display )   /* or esc_attr / wp_kses_post depending on context */
             echo $can_display; ?>"
```

### ⚪ OPTIONS_WRITE — `src/Promotions/InPluginUpsells/Endpoints/ProductRecommendationsRoute.php:95` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Promotions/InPluginUpsells/Endpoints/ProductRecommendationsRoute.php
+++ b/src/Promotions/InPluginUpsells/Endpoints/ProductRecommendationsRoute.php
@@ -95 +95 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option($request->get_param('option'), time());
```

### ⚪ OPTIONS_WRITE — `src/Promotions/WelcomeBanner/Endpoints/DismissWelcomeBannerRoute.php:84` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Promotions/WelcomeBanner/Endpoints/DismissWelcomeBannerRoute.php
+++ b/src/Promotions/WelcomeBanner/Endpoints/DismissWelcomeBannerRoute.php
@@ -84 +84 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option($request->get_param('action'), time());
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax-functions.php:346` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:give_form_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler give_ajax_form_search() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ajax-functions.php:345` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:give_form_search`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax give_ajax_form_search() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/process-donation.php:402` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:give_process_donation_login`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler give_process_form_login() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['give-login-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/plugins.php:580` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:deactivation_form_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax give_deactivation_form_submit() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/payments/functions.php:860` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $total reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/tools/views/html-admin-page-system-info.php:479` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=cache)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/tools/views/html-admin-page-system-info.php:583` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=cache)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/tools/views/html-admin-page-system-info.php:630` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=currency_position)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/admin/tools/views/html-admin-page-system-info.php:730` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=email_access)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/email-login-form.php:129` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=recaptcha_key)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/admin/tools/import/class-give-import-core-settings.php:460` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in upload_widget_settings_file (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/class-addon-activation-banner.php:464` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=true, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/plugins.php:299` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/tools/import/class-give-import-core-settings.php:232` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=give_settings, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:791` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from RAW-BODY reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:1323` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:1418` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_give_set_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:1423` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_give_custom_amount_minimum, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:1428` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_give_levels_minimum_amount, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:1433` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_give_levels_maximum_amount, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:1438` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_give_set_goal, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:1443` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_give_form_earnings, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:1459` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_give_donation_levels, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:1467` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_give_payment_total, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/admin/upgrades/upgrade-functions.php:1850` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_give_offline-donation-instruction_notification, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-give-cli-commands.php:1043` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=give_test_mode_default_gateway, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/class-give-cli-commands.php:1062` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=default_gateway, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/gateways/stripe/includes/give-stripe-helpers.php:346` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/payments/actions.php:459` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=_give_current_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/payments/actions.php:463` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=_give_current_page_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/payments/functions.php:864` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=give_earnings_total, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/DonorDashboards/Admin/Settings.php:309` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/FormBuilder/ServiceProvider.php:77` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `includes/ajax-functions.php:802` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in give_get_content_by_ajax_handler, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/login-register.php:198` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in give_log_user_in - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/login-register.php:199` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in give_log_user_in - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/admin/plugins.php:545` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler give_deactivation_form_submit is [ANY-LOGGED-IN? | CRITICAL] with guard=deactivation_survey_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_give_process_donation_login -> give_process_form_login`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_give_process_donation_login reaches give_process_form_login() with NO authorization guard, and that path touches password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `src\API\REST\V3\Routes\Campaigns\CampaignCommentsController.php:74` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `REST $this->namespace / . CampaignRoute::CAMPAIGN . -> get_items`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. engine8 sweep: entry point REST $this->namespace / . CampaignRoute::CAMPAIGN . reaches get_items() with NO authorization guard, and that path touches find() -> save() -> __invoke() -> password/auth material. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/gateways/stripe/includes/class-give-stripe-webhooks.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/stripe/includes/class-give-stripe-webhooks.php
+++ b/includes/gateways/stripe/includes/class-give-stripe-webhooks.php
@@ -76 +76 @@
+            // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
             $payload = @file_get_contents('php://input');
```

### ⚫ LFI — `src/Controller/PayPalWebhooks.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Controller/PayPalWebhooks.php
+++ b/src/Controller/PayPalWebhooks.php
@@ -66 +66 @@
+        // FIX: use an allowlist; validate_file($event) and restrict to a known base dir
         $event = json_decode(file_get_contents('php://input'), false);
```

### ⚫ LFI — `src/Framework/PaymentGateways/Traits/HasRequest.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/Framework/PaymentGateways/Traits/HasRequest.php
+++ b/src/Framework/PaymentGateways/Traits/HasRequest.php
@@ -27 +27 @@
+        // FIX: use an allowlist; validate_file($request) and restrict to a known base dir
         $request = file_get_contents('php://input');
```

### ⚫ XSS — `includes/admin/reports/graphing.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $form_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/graphing.php
+++ b/includes/admin/reports/graphing.php
@@ -472 +472 @@
+// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 <td><?php echo number_format( give_get_average_monthly_form_sales( $form_id ), 0 ); ?></td>
```

### ⚫ LFI — `src/Framework/Routes/Router.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Framework/Routes/Router.php
+++ b/src/Framework/Routes/Router.php
@@ -192 +192 @@
+            // FIX: use an allowlist; validate_file($requestData) and restrict to a known base dir
             $requestData = file_get_contents('php://input');
```

### ⚫ LFI — `src/PaymentGateways/Actions/GetGatewayDataFromRequest.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PaymentGateways/Actions/GetGatewayDataFromRequest.php
+++ b/src/PaymentGateways/Actions/GetGatewayDataFromRequest.php
@@ -25 +25 @@
+            // FIX: use an allowlist; validate_file($requestData) and restrict to a known base dir
             $requestData = file_get_contents('php://input');
```

### ⚫ LFI — `src/PaymentGateways/Gateways/PayPalStandard/Controllers/PayPalStandardWebhook.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PaymentGateways/Gateways/PayPalStandard/Controllers/PayPalStandardWebhook.php
+++ b/src/PaymentGateways/Gateways/PayPalStandard/Controllers/PayPalStandardWebhook.php
@@ -40 +40 @@
+        // FIX: use an allowlist; validate_file($eventData) and restrict to a known base dir
         $eventData = file_get_contents('php://input');
```

### ⚫ XSS — `includes/admin/donors/class-donor-table.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/donors/class-donor-table.php
+++ b/includes/admin/donors/class-donor-table.php
@@ -91 +91 @@
+                // FIX: esc_html( $search )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_attr($search); ?>">
```

### ⚫ XSS — `includes/admin/donors/class-donor-table.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/donors/class-donor-table.php
+++ b/includes/admin/donors/class-donor-table.php
@@ -156 +156 @@
+				// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 				echo sprintf( '<input type="hidden" name="status" value="%s"/>', esc_attr( $status ) );
```

### ⚫ XSS — `includes/admin/forms/dashboard-columns.php:498` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/forms/dashboard-columns.php
+++ b/includes/admin/forms/dashboard-columns.php
@@ -498 +498 @@
+			// FIX: esc_html( $search )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="text" id="give-forms-search-input" placeholder="<?php _e( 'Form Name or ID', 'give' ); ?>" name="s" value="<?php echo esc_attr( $search ); ?>">
```

### ⚫ XSS — `includes/admin/payments/class-payments-table.php:221` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payments/class-payments-table.php
+++ b/includes/admin/payments/class-payments-table.php
@@ -221 +221 @@
+				// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 				echo sprintf( '<input type="hidden" name="status" value="%s"/>', esc_attr( $status ) );
```

### ⚫ XSS — `includes/admin/payments/class-payments-table.php:259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payments/class-payments-table.php
+++ b/includes/admin/payments/class-payments-table.php
@@ -259 +259 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/admin/payments/class-payments-table.php:262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payments/class-payments-table.php
+++ b/includes/admin/payments/class-payments-table.php
@@ -262 +262 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/admin/payments/payments-history.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/payments/payments-history.php
+++ b/includes/admin/payments/payments-history.php
@@ -60 +60 @@
+				// FIX: esc_html( $_GET['donor'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo sprintf( '<input type="hidden" name="donor" value="%s"/>', absint( $_GET['donor'] ) );
```

### ⚫ XSS — `includes/admin/reports/class-donor-reports-table.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-donor-reports-table.php
+++ b/includes/admin/reports/class-donor-reports-table.php
@@ -107 +107 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/admin/reports/class-donor-reports-table.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/class-donor-reports-table.php
+++ b/includes/admin/reports/class-donor-reports-table.php
@@ -110 +110 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/admin/reports/graphing.php:544` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/graphing.php
+++ b/includes/admin/reports/graphing.php
@@ -544 +544 @@
+					// FIX: esc_html( $_GET['form-id'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="form-id" value="<?php echo absint( $_GET['form-id'] ); ?>" />
```

### ⚫ OPEN_REDIRECT — `includes/admin/reports/graphing.php:812` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/graphing.php
+++ b/includes/admin/reports/graphing.php
@@ -812 +812 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $dates, home_url() ) )
 	wp_redirect( esc_url_raw(add_query_arg( $dates, admin_url( 'edit.php?post_type=give_forms&page=give-reports&legacy=true&tab=' . esc_attr( $tab ) . '&view=' . esc_attr( $view ) . '&form-id=' . absint( $id ) ) ) ) );
```

### ⚫ XSS — `includes/admin/reports/reports.php:202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports/reports.php
+++ b/includes/admin/reports/reports.php
@@ -202 +202 @@
+				// FIX: esc_html( $view_id )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr( $view_id ); ?>" <?php selected( $view_id, $current_view ); ?>><?php echo $label; ?></option>
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-core-settings.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-core-settings.php
+++ b/includes/admin/tools/import/class-give-import-core-settings.php
@@ -277 +277 @@
+					// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" value="<?php echo esc_attr( $type ); ?>" name="type">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-core-settings.php:278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-core-settings.php
+++ b/includes/admin/tools/import/class-give-import-core-settings.php
@@ -278 +278 @@
+					// FIX: esc_html( $file_name )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" value="<?php echo esc_attr( $file_name ); ?>" name="file_name">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-core-settings.php:365` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-core-settings.php
+++ b/includes/admin/tools/import/class-give-import-core-settings.php
@@ -365 +365 @@
+							// FIX: esc_html( $json )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="file" name="json" class="give-upload-json-file" value="<?php echo esc_attr($json); ?>"
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-donations.php:409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-donations.php
+++ b/includes/admin/tools/import/class-give-import-donations.php
@@ -409 +409 @@
+					// FIX: esc_html( $_REQUEST['mapto'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" value='<?php echo esc_attr( maybe_serialize( $_REQUEST['mapto'] ) ); ?>' name="mapto" class="mapto">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-donations.php:410` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-donations.php
+++ b/includes/admin/tools/import/class-give-import-donations.php
@@ -410 +410 @@
+					// FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" value="<?php echo esc_attr($csv); ?>" name="csv" class="csv">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-donations.php:411` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-donations.php
+++ b/includes/admin/tools/import/class-give-import-donations.php
@@ -411 +411 @@
+					// FIX: esc_html( $_REQUEST['mode'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" value="<?php echo esc_attr( $_REQUEST['mode'] ); ?>" name="mode" class="mode">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-donations.php:412` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-donations.php
+++ b/includes/admin/tools/import/class-give-import-donations.php
@@ -412 +412 @@
+					// FIX: esc_html( $_REQUEST['create_user'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" value="<?php echo esc_attr( $_REQUEST['create_user'] ); ?>" name="create_user" class="create_user">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-donations.php:413` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-donations.php
+++ b/includes/admin/tools/import/class-give-import-donations.php
@@ -413 +413 @@
+					// FIX: esc_html( $_REQUEST['delete_csv'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" value="<?php echo esc_attr( $_REQUEST['delete_csv'] ); ?>" name="delete_csv" class="delete_csv">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-donations.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-donations.php
+++ b/includes/admin/tools/import/class-give-import-donations.php
@@ -414 +414 @@
+					// FIX: esc_html( $delimiter )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" value="<?php echo esc_attr( $delimiter ); ?>" name="delimiter">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-donations.php:415` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-donations.php
+++ b/includes/admin/tools/import/class-give-import-donations.php
@@ -415 +415 @@
+					// FIX: esc_html( $_REQUEST['dry_run'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" value="<?php echo esc_attr(absint( $_REQUEST['dry_run']) ); ?>" name="dry_run">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-donations.php:416` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-donations.php
+++ b/includes/admin/tools/import/class-give-import-donations.php
@@ -416 +416 @@
+					// FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" value='<?php echo esc_attr( maybe_serialize( self::get_importer( $csv, 0, $delimiter ) ) ); ?>' name="main_key" class="main_key">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-subscriptions.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-subscriptions.php
+++ b/includes/admin/tools/import/class-give-import-subscriptions.php
@@ -355 +355 @@
+                    // FIX: esc_html( $_REQUEST['mapto'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" value='<?php echo esc_attr(maybe_serialize($_REQUEST['mapto'])); ?>' name="mapto" class="mapto">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-subscriptions.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-subscriptions.php
+++ b/includes/admin/tools/import/class-give-import-subscriptions.php
@@ -356 +356 @@
+                    // FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" value="<?php echo esc_attr((int)$csv); ?>" name="csv" class="csv">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-subscriptions.php:357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-subscriptions.php
+++ b/includes/admin/tools/import/class-give-import-subscriptions.php
@@ -357 +357 @@
+                    // FIX: esc_html( $_REQUEST['mode'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" value="<?php echo esc_attr(isset($_REQUEST['mode']) ? sanitize_text_field((string)$_REQUEST['mode']) : ''); ?>" name="mode" class="mode">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-subscriptions.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-subscriptions.php
+++ b/includes/admin/tools/import/class-give-import-subscriptions.php
@@ -358 +358 @@
+                    // FIX: esc_html( $_REQUEST['create_user'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" value="<?php echo esc_attr(isset($_REQUEST['create_user']) ? (int)$_REQUEST['create_user'] : 0); ?>" name="create_user" class="create_user">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-subscriptions.php:359` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-subscriptions.php
+++ b/includes/admin/tools/import/class-give-import-subscriptions.php
@@ -359 +359 @@
+                    // FIX: esc_html( $_REQUEST['delete_csv'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" value="<?php echo esc_attr(isset($_REQUEST['delete_csv']) ? (int)$_REQUEST['delete_csv'] : 0); ?>" name="delete_csv" class="delete_csv">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-subscriptions.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-subscriptions.php
+++ b/includes/admin/tools/import/class-give-import-subscriptions.php
@@ -360 +360 @@
+                    // FIX: esc_html( $delimiter )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" value="<?php echo esc_attr($delimiter); ?>" name="delimiter">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-subscriptions.php:361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-subscriptions.php
+++ b/includes/admin/tools/import/class-give-import-subscriptions.php
@@ -361 +361 @@
+                    // FIX: esc_html( $_REQUEST['dry_run'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" value="<?php echo esc_attr(isset($_REQUEST['dry_run']) ? (int)$_REQUEST['dry_run'] : 0); ?>" name="dry_run">
```

### ⚫ XSS — `includes/admin/tools/import/class-give-import-subscriptions.php:362` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/import/class-give-import-subscriptions.php
+++ b/includes/admin/tools/import/class-give-import-subscriptions.php
@@ -362 +362 @@
+                    // FIX: esc_html( $csv )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" value='<?php echo esc_attr(maybe_serialize(self::get_importer($csv, 0, $delimiter))); ?>' name="main_key" class="main_key">
```

### ⚫ XSS — `includes/admin/upgrades/views/upgrades.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/upgrades/views/upgrades.php
+++ b/includes/admin/upgrades/views/upgrades.php
@@ -103 +103 @@
+												// FIX: esc_html( $is_disabled )   /* or esc_attr / wp_kses_post depending on context */
 												data-redirect-url="<?php echo esc_url( admin_url( '/edit.php?post_type=give_forms&page=give-updates&give-restart-db-upgrades=1' ) ); ?>"<?php echo $is_disabled; ?>><?php _e( 'Restart Upgrades', 'give' ); ?></button>
```

### ⚫ XSS — `includes/admin/upgrades/views/upgrades.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/upgrades/views/upgrades.php
+++ b/includes/admin/upgrades/views/upgrades.php
@@ -107 +107 @@
+												// FIX: esc_html( $is_disabled )   /* or esc_attr / wp_kses_post depending on context */
 												data-redirect-url="<?php echo esc_url( admin_url( '/edit.php?post_type=give_forms&page=give-updates&give-pause-db-upgrades=1' ) ); ?>"<?php echo $is_disabled; ?>>
```

### ⚫ XSS — `includes/forms/template.php:1503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1503 +1503 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="give-create-account-wrap-<?php echo $form_id; ?>" class="form-row <?php echo esc_attr( $class ); ?> form-row-responsive">
```

### ⚫ XSS — `includes/forms/template.php:1597` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1597 +1597 @@
+	// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 	<fieldset id="give-login-fields-<?php echo esc_attr( $form_id ); ?>">
```

### ⚫ XSS — `includes/forms/template.php:1635` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1635 +1635 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="give-user-login-wrap-<?php echo esc_attr( $form_id ); ?>" class="form-row form-row-first form-row-responsive">
```

### ⚫ XSS — `includes/forms/template.php:1636` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1636 +1636 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<label class="give-label" for="give-user-login-<?php echo esc_attr( $form_id ); ?>">
```

### ⚫ XSS — `includes/forms/template.php:1645` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1645 +1645 @@
+					   // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 					   name="give_user_login" id="give-user-login-<?php echo esc_attr( $form_id ); ?>" value=""
```

### ⚫ XSS — `includes/forms/template.php:1649` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1649 +1649 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="give-user-pass-wrap-<?php echo esc_attr( $form_id ); ?>"
```

### ⚫ XSS — `includes/forms/template.php:1651` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1651 +1651 @@
+				// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 				<label class="give-label" for="give-user-pass-<?php echo esc_attr( $form_id ); ?>">
```

### ⚫ XSS — `includes/forms/template.php:1658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1658 +1658 @@
+					   // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 					   type="password" name="give_user_pass" id="give-user-pass-<?php echo esc_attr( $form_id ); ?>"
```

### ⚫ XSS — `includes/forms/template.php:1666` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1666 +1666 @@
+		// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="give-user-login-submit-<?php echo esc_attr( $form_id ); ?>" class="give-clearfix">
```

### ⚫ XSS — `includes/forms/template.php:1675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -1675 +1675 @@
+			// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="give-forgot-password-wrap-<?php echo esc_attr( $form_id ); ?>" class="give_login_forgot_password">
```

### ⚫ XSS — `includes/forms/template.php:2364` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -2364 +2364 @@
+	// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="give-form-id" value="<?php echo intval( $form_id ); ?>"/>
```

### ⚫ XSS — `includes/forms/template.php:2376` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -2376 +2376 @@
+			   // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			   value="<?php echo give_maybe_sanitize_amount( give_get_form_minimum_price( $form_id ) ); ?>"/>
```

### ⚫ XSS — `includes/forms/template.php:2378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/forms/template.php
+++ b/includes/forms/template.php
@@ -2378 +2378 @@
+			   // FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 			   value="<?php echo give_maybe_sanitize_amount( give_get_form_maximum_price( $form_id ) ); ?>"/>
```

### ⚫ OPEN_REDIRECT — `includes/gateways/actions.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/gateways/actions.php
+++ b/includes/gateways/actions.php
@@ -29 +29 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_POST['payment-mode'], home_url() ) )
 		wp_redirect( esc_url_raw( add_query_arg( 'payment-mode', $_POST['payment-mode'] ) ) );
```

### ⚫ XSS — `src/Onboarding/Setup/templates/index.html.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/Onboarding/Setup/templates/index.html.php
+++ b/src/Onboarding/Setup/templates/index.html.php
@@ -29 +29 @@
+                // FIX: esc_html( $_GET['give_setup_stripe_error'] )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_html($_GET['give_setup_stripe_error']); ?></p>
```

---

```
======================================
Round Summary

Target:          give
Version:         4.18.0.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      153  FalsePositives(x-verified): 55
Root Cause:      value="<?php echo $start_date ? date_i18n( give_date_format(), $start_date ) : '
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
