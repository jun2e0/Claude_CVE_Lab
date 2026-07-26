# Vulnerability Scan Report — `masterstudy-lms-learning-management-system` v3.7.38

- Generated: 2026-07-26 06:01:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d2e13f510ab93e4cffbd90d299e9f09ce0c29a388cfed9f9c02778b1c8dc5207`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 34 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `_core/lms/classes/course.php:431` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/course.php
+++ b/_core/lms/classes/course.php
@@ -431 +431 @@
+			// FIX: strip CR/LF and sanitize before header( $cookie_name )
 			setcookie( $cookie_name, implode( ',', $posts ), time() + ( 86400 * 30 * 30 ), '/' );
```

### 🟠 XSS — `_core/settings/demo_import/wordpress-importer/class-stm-wp-import-base.php:375` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/_core/settings/demo_import/wordpress-importer/class-stm-wp-import-base.php
+++ b/_core/settings/demo_import/wordpress-importer/class-stm-wp-import-base.php
@@ -375 +375 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . $user_id->get_error_message();
```

### 🟠 PATH_TRAVERSAL — `includes/Http/Controllers/Course/CourseTemplate/DuplicateCourseTemplateController.php:28` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches copy with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/Http/Controllers/Course/CourseTemplate/DuplicateCourseTemplateController.php
+++ b/includes/Http/Controllers/Course/CourseTemplate/DuplicateCourseTemplateController.php
@@ -28 +28 @@
+		// FIX: sanitize_file_name( basename( $result ) ) + base-dir containment check
 		$result = $repository->copy( $data['title'], $data['duplicate_id'] );
```

### 🟡 SSRF — `_core/lms/classes/cart.php:490` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/cart.php
+++ b/_core/lms/classes/cart.php
@@ -490 +490 @@
+// FIX: wp_http_validate_url( $req ) + host allowlist before the request
 $req = wp_remote_post(
```

### 🟡 XSS — `_core/lms/classes/models/admin/StmStatisticsListTable.php:264` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/models/admin/StmStatisticsListTable.php
+++ b/_core/lms/classes/models/admin/StmStatisticsListTable.php
@@ -264 +264 @@
+// FIX: esc_html( $extra_tablenav )   /* or esc_attr / wp_kses_post depending on context */
 echo stm_lms_filtered_output( $extra_tablenav ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 SQLI — `_core/stm-lms-templates/pmpro/pages/cancel.php:47` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/_core/stm-lms-templates/pmpro/pages/cancel.php
+++ b/_core/stm-lms-templates/pmpro/pages/cancel.php
@@ -47 +47 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $level_names )   /* never interpolate raw */
 $level_names = $wpdb->get_col( "SELECT name FROM $wpdb->pmpro_membership_levels WHERE id IN('" . implode( "','", $old_level_ids ) . "')" );
```

### 🟢 LFI — `_core/lms/classes/templates.php:209` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $stm_lms_vars/$template_name)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/templates.php
+++ b/_core/lms/classes/templates.php
@@ -209 +209 @@
+// FIX: use an allowlist; validate_file($tpl) and restrict to a known base dir
 include $tpl;
```

### 🟢 XSS — `_core/lms/classes/templates.php:217` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $template_name)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/templates.php
+++ b/_core/lms/classes/templates.php
@@ -217 +217 @@
+// FIX: esc_html( $template_name )   /* or esc_attr / wp_kses_post depending on context */
 echo self::load_lms_template( $template_name, $stm_lms_vars );
```

### 🟢 PATH_TRAVERSAL — `_core/lms/classes/user.php:2285` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/user.php
+++ b/_core/lms/classes/user.php
@@ -2285 +2285 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 unlink( $file );
```

### 🟢 FILE_UPLOAD — `_core/lms/classes/user.php:2288` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/user.php
+++ b/_core/lms/classes/user.php
@@ -2288 +2288 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 move_uploaded_file( $file_upload, $file );
```

### 🔵 HEADER_INJECTION — `_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php:182` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -182 +182 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### 🔵 HEADER_INJECTION — `_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php:207` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -207 +207 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### 🔵 HEADER_INJECTION — `_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php:228` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -228 +228 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `_core/lms/classes/guest_checkout.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:stm_lms_fast_register`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler fast_register() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `_core/libraries/announcement/main.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_lms_ajax_add_feedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_add_feedback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `_core/libraries/compatibility/notices.php:142` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_close_cb_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax stm_lms_ajax_close_cb_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `_core/libraries/admin-notification-popup/classes/STMHandlerNotification.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_notification_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax updateNoticeAction() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `_core/libraries/admin-notices/classes/STMHandler.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stm_notice_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax updateNoticeAction() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `_core/includes/elementor/helpers/ajax_actions.php:343` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ms_lms_blog_pagination`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler ms_lms_blog_pagination() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['blog'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `_core/libraries/paypal/includes/classes/WebHook.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/_core/libraries/paypal/includes/classes/WebHook.php
+++ b/_core/libraries/paypal/includes/classes/WebHook.php
@@ -71 +71 @@
+		// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 		if( empty($data = file_get_contents('php://input')) ){
```

### ⚫ LFI — `_core/libraries/stm-mailchimp-integration/classes/STMMailchimpRequest.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/_core/libraries/stm-mailchimp-integration/classes/STMMailchimpRequest.php
+++ b/_core/libraries/stm-mailchimp-integration/classes/STMMailchimpRequest.php
@@ -72 +72 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		if ( $json = file_get_contents( 'php://input' ) ) {
```

### ⚫ LFI — `_core/lms/classes/class-wp-request.php:132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/class-wp-request.php
+++ b/_core/lms/classes/class-wp-request.php
@@ -132 +132 @@
+			// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 			$json = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `_core/lms/classes/helpers.php:636` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/helpers.php
+++ b/_core/lms/classes/helpers.php
@@ -636 +636 @@
+			// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 			$request_body = file_get_contents( 'php://input' );
```

### ⚫ XSS — `_core/lms/classes/models/admin/StmStatisticsListTable.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/models/admin/StmStatisticsListTable.php
+++ b/_core/lms/classes/models/admin/StmStatisticsListTable.php
@@ -306 +306 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `_core/lms/classes/models/admin/StmStatisticsListTable.php:321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/models/admin/StmStatisticsListTable.php
+++ b/_core/lms/classes/models/admin/StmStatisticsListTable.php
@@ -321 +321 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ LFI — `_core/includes/user_manager/UserManager.Course.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/includes/user_manager/UserManager.Course.php
+++ b/_core/includes/user_manager/UserManager.Course.php
@@ -105 +105 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `_core/includes/wizard/main.php:105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/includes/wizard/main.php
+++ b/_core/includes/wizard/main.php
@@ -105 +105 @@
+		// FIX: use an allowlist; validate_file($user_settings) and restrict to a known base dir
 		$user_settings = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `_core/includes/wizard/main.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/includes/wizard/main.php
+++ b/_core/includes/wizard/main.php
@@ -141 +141 @@
+		// FIX: use an allowlist; validate_file($business_type) and restrict to a known base dir
 		$business_type = file_get_contents( 'php://input' );
```

### ⚫ LFI — `_core/libraries/nuxy/settings/settings.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/libraries/nuxy/settings/settings.php
+++ b/_core/libraries/nuxy/settings/settings.php
@@ -197 +197 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `_core/libraries/nuxy/settings/settings.php:290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/libraries/nuxy/settings/settings.php
+++ b/_core/libraries/nuxy/settings/settings.php
@@ -290 +290 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = json_decode( file_get_contents( 'php://input' ) );
```

### ⚫ OPEN_REDIRECT — `_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -182 +182 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### ⚫ OPEN_REDIRECT — `_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php:207` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -207 +207 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### ⚫ OPEN_REDIRECT — `_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php:228` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches header_location, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
+++ b/_core/libraries/stm-mailchimp-integration/classes/STMMailChimpBase.php
@@ -228 +228 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 		header( 'Location: ' . $_SERVER['HTTP_REFERER'] );
```

### ⚫ LFI — `_core/lms/classes/chat.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/chat.php
+++ b/_core/lms/classes/chat.php
@@ -18 +18 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `_core/lms/classes/guest_checkout.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/guest_checkout.php
+++ b/_core/lms/classes/guest_checkout.php
@@ -254 +254 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `_core/lms/classes/guest_checkout.php:430` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/guest_checkout.php
+++ b/_core/lms/classes/guest_checkout.php
@@ -430 +430 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `_core/lms/classes/user.php:267` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/user.php
+++ b/_core/lms/classes/user.php
@@ -267 +267 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `_core/lms/classes/user.php:370` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/user.php
+++ b/_core/lms/classes/user.php
@@ -370 +370 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `_core/lms/classes/user.php:1754` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/user.php
+++ b/_core/lms/classes/user.php
@@ -1754 +1754 @@
+		// FIX: use an allowlist; validate_file($user_data) and restrict to a known base dir
 		$user_data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `_core/lms/classes/user.php:2135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/user.php
+++ b/_core/lms/classes/user.php
@@ -2135 +2135 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `_core/lms/classes/user.php:2453` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/lms/classes/user.php
+++ b/_core/lms/classes/user.php
@@ -2453 +2453 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body    = file_get_contents( 'php://input' );
```

### ⚫ LFI — `_core/settings/page_generator/api/get.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/_core/settings/page_generator/api/get.php
+++ b/_core/settings/page_generator/api/get.php
@@ -139 +139 @@
+	// FIX: use an allowlist; validate_file($pages) and restrict to a known base dir
 	$pages = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `_core/libraries/nuxy/helpers/file_upload.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/libraries/nuxy/helpers/file_upload.php
+++ b/_core/libraries/nuxy/helpers/file_upload.php
@@ -71 +71 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		$file        = ( isset( $_FILES['file']['tmp_name'] ) ) ? file_get_contents( sanitize_text_field( $_FILES['file']['tmp_name'] ) ) : '';
```

### ⚫ XSS — `_core/lms/helpers.php:1062` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/lms/helpers.php
+++ b/_core/lms/helpers.php
@@ -1062 +1062 @@
+					// FIX: esc_html( $single_term )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo esc_html( $single_term->slug ); ?>" <?php echo ( $current_taxonomy == $single_term->slug ) ? 'selected="selected"' : ''; //phpcs:ignore ?>><?php echo esc_html( $single_term->name . ' (' . $single_term->count . ')' ); ?></option>
```

### ⚫ XSS — `_core/lms/views/addons/main.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/lms/views/addons/main.php
+++ b/_core/lms/views/addons/main.php
@@ -7 +7 @@
+			// FIX: esc_html( $_GET['search'] )   /* or esc_attr / wp_kses_post depending on context */
 			value="<?php echo esc_attr( $_GET['search'] ?? '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ LFI — `_core/settings/lms_wpcfto_helpers.php:217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/settings/lms_wpcfto_helpers.php
+++ b/_core/settings/lms_wpcfto_helpers.php
@@ -217 +217 @@
+			// FIX: use an allowlist; validate_file($s_args['include']) and restrict to a known base dir
 			$s_args['include'] = explode( ',', sanitize_text_field( $_GET['ids'] ) );
```

### ⚫ XSS — `_core/stm-lms-templates/components/authorization/main.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/stm-lms-templates/components/authorization/main.php
+++ b/_core/stm-lms-templates/components/authorization/main.php
@@ -128 +128 @@
+		// FIX: esc_html( $session_limit_notice )   /* or esc_attr / wp_kses_post depending on context */
 		'session_limit_active': '<?php echo esc_html( ! empty( $session_limit_notice ) ); ?>',
```

### ⚫ XSS — `_core/stm-lms-templates/pmpro/pages/billing.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/stm-lms-templates/pmpro/pages/billing.php
+++ b/_core/stm-lms-templates/pmpro/pages/billing.php
@@ -356 +356 @@
+										// FIX: esc_html( $_REQUEST['CVV'] )   /* or esc_attr / wp_kses_post depending on context */
 										echo esc_attr( $_REQUEST['CVV'] );
```

### ⚫ XSS — `_core/stm-lms-templates/pmpro/pages/cancel.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/stm-lms-templates/pmpro/pages/cancel.php
+++ b/_core/stm-lms-templates/pmpro/pages/cancel.php
@@ -62 +62 @@
+				// FIX: esc_html( $_REQUEST['levelstocancel'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="levelstocancel" value="<?php echo esc_attr( $_REQUEST['levelstocancel'] ); ?>" />
```

### ⚫ XSS — `_core/stm-lms-templates/pmpro/pages/checkout.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/stm-lms-templates/pmpro/pages/checkout.php
+++ b/_core/stm-lms-templates/pmpro/pages/checkout.php
@@ -52 +52 @@
+		// FIX: esc_html( $_REQUEST['review'] )   /* or esc_attr / wp_kses_post depending on context */
 		action="<?php echo ( ! empty( $_REQUEST['review'] ) ) ? esc_attr( pmpro_url( 'checkout', '?level=' . $pmpro_level->id ) ) : ''; ?>"
```

### ⚫ XSS — `_core/stm-lms-templates/shortcodes/stm_courses_searchbox.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/stm-lms-templates/shortcodes/stm_courses_searchbox.php
+++ b/_core/stm-lms-templates/shortcodes/stm_courses_searchbox.php
@@ -19 +19 @@
+			// FIX: esc_html( $_GET['search'] )   /* or esc_attr / wp_kses_post depending on context */
 			var stm_lms_search_value = '<?php echo ( ! empty( $_GET['search'] ) ) ? sanitize_text_field( $_GET['search'] ) : '';  // phpcs:ignore ?>';
```

### ⚫ XSS — `_core/stm-lms-templates/stm-lms-instructor-public.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/stm-lms-templates/stm-lms-instructor-public.php
+++ b/_core/stm-lms-templates/stm-lms-instructor-public.php
@@ -99 +99 @@
+// FIX: esc_html( $profile_style )   /* or esc_attr / wp_kses_post depending on context */
 <div class="masterstudy-instructor-public <?php echo esc_attr( 'masterstudy-instructor-public_' . $profile_style ); ?>">
```

### ⚫ XSS — `_core/stm-lms-templates/stm-lms-student-public.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/_core/stm-lms-templates/stm-lms-student-public.php
+++ b/_core/stm-lms-templates/stm-lms-student-public.php
@@ -91 +91 @@
+// FIX: esc_html( $profile_style )   /* or esc_attr / wp_kses_post depending on context */
 <div class="masterstudy-student-public <?php echo esc_attr( 'masterstudy-student-public_' . $profile_style ); ?>">
```

---

```
======================================
Round Summary

Target:          masterstudy-lms-learning-management-system
Version:         3.7.38
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      19  FalsePositives(x-verified): 34
Root Cause:      setcookie( $cookie_name, implode( ',', $posts ), time() + ( 86400 * 30 * 30 ), '
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
