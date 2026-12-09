# Vulnerability Scan Report — `zero-bs-crm` v6.8.7

- Generated: 2026-12-09 11:29:26Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4113efc155c98454ed5db8e8acf9b0e4620b25b14a03821fcb7482ca5b786da7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🔶 axis_review | 8 |
| 🟣 authz_review | 12 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 12 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 27 |

> Knowledge base has 50 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/ZeroBSCRM.MetaBoxes3.Contacts.php:578` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Contacts.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Contacts.php
@@ -578 +578 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				&& move_uploaded_file( $_FILES['zbsc_profile-picture-file']['tmp_name'], $avatar_path . '/' . $avatar_filename )
```

### 🟡 SSRF — `admin/activation/wizard.ajax.php:81` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/activation/wizard.ajax.php
+++ b/admin/activation/wizard.ajax.php
@@ -81 +81 @@
+// FIX: wp_http_validate_url( $input ) + host allowlist before the request
 wp_remote_post(
```

### 🟡 SSRF — `includes/ZeroBSCRM.AJAX.php:1300` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.AJAX.php
+++ b/includes/ZeroBSCRM.AJAX.php
@@ -1300 +1300 @@
+// FIX: wp_http_validate_url( $gSays ) + host allowlist before the request
 $gSays = wp_remote_post(
```

### 🟡 LFI — `includes/ZeroBSCRM.InvoiceBuilder.php:247` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.InvoiceBuilder.php
+++ b/includes/ZeroBSCRM.InvoiceBuilder.php
@@ -247 +247 @@
+// FIX: use an allowlist; validate_file($pdf_path) and restrict to a known base dir
 readfile( $pdf_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
```

### 🟡 LFI — `includes/ZeroBSCRM.QuoteBuilder.php:63` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.QuoteBuilder.php
+++ b/includes/ZeroBSCRM.QuoteBuilder.php
@@ -63 +63 @@
+// FIX: use an allowlist; validate_file($pdf_path) and restrict to a known base dir
 readfile( $pdf_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_readfile
```

### 🟡 SSRF — `includes/jpcrm-usage-tracking.php:51` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/jpcrm-usage-tracking.php
+++ b/includes/jpcrm-usage-tracking.php
@@ -51 +51 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟢 XSS — `includes/jpcrm-mail-templating.php:938` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $content/$title)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/jpcrm-mail-templating.php
+++ b/includes/jpcrm-mail-templating.php
@@ -938 +938 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🔵 FILE_UPLOAD — `includes/ZeroBSCRM.CSVImporter.php:191` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.CSVImporter.php
+++ b/includes/ZeroBSCRM.CSVImporter.php
@@ -191 +191 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( ! move_uploaded_file( $csv_file_data['tmp_name'], $file_path ) ) {
```

### 🔵 OPEN_REDIRECT — `includes/ZeroBSCRM.Core.php:2313` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.Core.php
+++ b/includes/ZeroBSCRM.Core.php
@@ -2313 +2313 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 					wp_redirect( $redirect );
```

### 🔵 FILE_UPLOAD — `includes/ZeroBSCRM.FileUploads.php:656` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.FileUploads.php
+++ b/includes/ZeroBSCRM.FileUploads.php
@@ -656 +656 @@
+	// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	if ( ! move_uploaded_file( $_FILES[ $param_name ]['tmp_name'], $private_path ) ) {
```

### 🔵 AUTH_BYPASS — `modules/portal/endpoints/class-details-endpoint.php:54` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_set_password`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_set_password, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/portal/endpoints/class-details-endpoint.php
+++ b/modules/portal/endpoints/class-details-endpoint.php
@@ -54 +54 @@
+						// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 						wp_set_password( sanitize_text_field( $_POST['password'] ), $uid );
```

### ⚪ XSS — `admin/dashboard/partials/first-use-dashboard-woo.block.php:104` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/dashboard/partials/first-use-dashboard-woo.block.php
+++ b/admin/dashboard/partials/first-use-dashboard-woo.block.php
@@ -104 +104 @@
+// FIX: esc_html( $_GET['zbs-welcome-tour'] )   /* or esc_attr / wp_kses_post depending on context */
 <script>var jpcrm_show_first_use_dash = <?php echo isset( $_GET['zbs-welcome-tour'] ) ? 'false' : 'true'; ?>;</script>
```

### ⚪ XSS — `admin/dashboard/partials/first-use-dashboard.block.php:125` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/dashboard/partials/first-use-dashboard.block.php
+++ b/admin/dashboard/partials/first-use-dashboard.block.php
@@ -125 +125 @@
+// FIX: esc_html( $_GET['zbs-welcome-tour'] )   /* or esc_attr / wp_kses_post depending on context */
 <script>var jpcrm_show_first_use_dash = <?php echo isset( $_GET['zbs-welcome-tour'] ) ? 'false' : 'true'; ?>;</script>
```

### ⚪ LFI — `includes/ZeroBSCRM.CustomerFilters.php:382` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.CustomerFilters.php
+++ b/includes/ZeroBSCRM.CustomerFilters.php
@@ -382 +382 @@
+			// FIX: use an allowlist; validate_file($srcArr[ $fieldPrefix . 'require-email' ]) and restrict to a known base dir
 			( isset( $srcArr[ $fieldPrefix . 'require-email' ] ) && ! empty( $srcArr[ $fieldPrefix . 'require-email' ] ) )
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/dashboard/dashboard.ajax.php:188` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zbs_dash_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax jpcrm_dash_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/mail-delivery.ajax.php:221` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zbs_maildelivery_validation_wp_mail`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax zeroBSCRM_AJAX_mailDelivery_validateWPMail() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/mail-delivery.ajax.php:341` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zbs_maildelivery_validation_smtp`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax zeroBSCRM_AJAX_mailDelivery_validateSMTP() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/mail-delivery.ajax.php:540` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:jpcrm_maildelivery_validation_api`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax jpcrm_ajax_mail_delivery_validate_api_oauth() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/mail-delivery.ajax.php:765` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zbs_maildelivery_remove`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax zeroBSCRM_AJAX_mailDelivery_removeMailDelivery() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/mail-delivery.ajax.php:846` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zbs_maildelivery_setdefault`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax zeroBSCRM_AJAX_mailDelivery_setMailDeliveryAsDefault() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ZeroBSCRM.AJAX.php:1674` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:zbs_lead_form_capture`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler zbs_lead_form_capture() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ZeroBSCRM.AJAX.php:72` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zbs_save_email_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax zbs_save_email_status() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ZeroBSCRM.AJAX.php:162` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:logclose`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax zeroBSCRM_AJAX_logClose() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ZeroBSCRM.AJAX.php:238` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:markFeedback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax zeroBSCRM_AJAX_markFeedback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ZeroBSCRM.AJAX.php:1799` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:updateListViewColumns`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax zeroBSCRM_AJAX_updateListViewColumns() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/ZeroBSCRM.AJAX.php:4874` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:zbs_admin_top_menu_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax zeroBSCRM_admin_top_menu_save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/forms/form-content.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/forms/form-naked.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/forms/form-simple.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/ZeroBSCRM.CSVImporter.php:143` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in jpcrm_csvimporter_lite_preflight_checks (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/dashboard/dashboard.ajax.php:178` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/ZeroBSCRM.AJAX.php:229` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/ZeroBSCRM.GeneralFuncs.php:84` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=metaboxhidden_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/class-endpoint-listener.php:123` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in verify_listener_key - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `modules/woo-sync/includes/class-woo-sync.php:1402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/woo-sync/includes/class-woo-sync.php
+++ b/modules/woo-sync/includes/class-woo-sync.php
@@ -1402 +1402 @@
+		// FIX: use an allowlist; validate_file($request) and restrict to a known base dir
 		$request = file_get_contents('php://input');
```

### ⚫ LFI — `api/companies.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/companies.php
+++ b/api/companies.php
@@ -22 +22 @@
+// FIX: use an allowlist; validate_file($json_params) and restrict to a known base dir
 $json_params    = file_get_contents( 'php://input' );
```

### ⚫ LFI — `api/create_company.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/create_company.php
+++ b/api/create_company.php
@@ -15 +15 @@
+// FIX: use an allowlist; validate_file($json_params) and restrict to a known base dir
 $json_params = file_get_contents( 'php://input' );
```

### ⚫ LFI — `api/create_customer.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/create_customer.php
+++ b/api/create_customer.php
@@ -15 +15 @@
+// FIX: use an allowlist; validate_file($json_params) and restrict to a known base dir
 $json_params  = file_get_contents( 'php://input' );
```

### ⚫ LFI — `api/create_event.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/create_event.php
+++ b/api/create_event.php
@@ -16 +16 @@
+// FIX: use an allowlist; validate_file($json_params) and restrict to a known base dir
 $json_params    = file_get_contents( 'php://input' );
```

### ⚫ LFI — `api/create_transaction.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/create_transaction.php
+++ b/api/create_transaction.php
@@ -20 +20 @@
+// FIX: use an allowlist; validate_file($json_params) and restrict to a known base dir
 $json_params = file_get_contents( 'php://input' );
```

### ⚫ LFI — `api/customers.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/customers.php
+++ b/api/customers.php
@@ -32 +32 @@
+// FIX: use an allowlist; validate_file($json_params) and restrict to a known base dir
 $json_params     = file_get_contents( 'php://input' );
```

### ⚫ LFI — `api/webhook.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/api/webhook.php
+++ b/api/webhook.php
@@ -52 +52 @@
+// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 $raw_input   = file_get_contents( 'php://input' );
```

### ⚫ SSRF — `includes/ZeroBSCRM.GeneralFuncs.php:460` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.GeneralFuncs.php
+++ b/includes/ZeroBSCRM.GeneralFuncs.php
@@ -460 +460 @@
+		// FIX: wp_http_validate_url( $ip_data_in ) + host allowlist before the request
 		$ip_data_in = wp_remote_get( 'http://www.geoplugin.net/json.gp?ip='.$ip, array(
```

### ⚫ XSS — `admin/contact/add-file.page.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/contact/add-file.page.php
+++ b/admin/contact/add-file.page.php
@@ -240 +240 @@
+						// FIX: esc_html( $ourFile['url'] )   /* or esc_attr / wp_kses_post depending on context */
 						(<a href="<?php echo esc_url( $ourFile['url'] ); ?>" target="_blank"><?php echo esc_html( __( 'View file', 'zero-bs-crm' ) ); ?></a>)</em>
```

### ⚫ XSS — `admin/contact/add-file.page.php:247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/contact/add-file.page.php
+++ b/admin/contact/add-file.page.php
@@ -247 +247 @@
+				// FIX: esc_html( $ourFile['title'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input class="ui field input" id="title" name="title" value="<?php echo ! empty( $ourFile['title'] ) ? esc_attr( $ourFile['title'] ) : ''; ?>" />
```

### ⚫ XSS — `admin/contact/add-file.page.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/contact/add-file.page.php
+++ b/admin/contact/add-file.page.php
@@ -250 +250 @@
+				// FIX: esc_html( $ourFile['desc'] )   /* or esc_attr / wp_kses_post depending on context */
 				<textarea class="ui field textarea" id="desc" name="desc"><?php echo ! empty( $ourFile['desc'] ) ? esc_attr( $ourFile['desc'] ) : ''; ?></textarea>
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Forms.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Forms.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Forms.php
@@ -119 +119 @@
+								// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="text" name="<?php echo esc_attr( $this->fieldPrefix . $fieldK ); ?>" id="<?php echo esc_attr( $fieldK ); ?>" class="form-control widetext" placeholder="<?php echo ! empty( $fieldV[2] ) ? esc_attr( __( $fieldV[2], 'zero-bs-crm' ) ) : ''; ?>" value="<?php echo ! empty( $form[ $fieldK ] ) ? esc_attr( $form[ $fieldK ] ) : ''; ?>" />
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Forms.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Forms.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Forms.php
@@ -129 +129 @@
+								// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 								<textarea name="<?php echo esc_attr( $this->fieldPrefix . $fieldK ); ?>" id="<?php echo esc_attr( $fieldK ); ?>" class="form-control" placeholder="<?php echo ! empty( $fieldV[2] ) ? esc_attr( __( $fieldV[2], 'zero-bs-crm' ) ) : ''; ?>"><?php echo ! empty( $form[ $fieldK ] ) ? esc_textarea( $form[ $fieldK ] ) : ''; ?></textarea>
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Invoices.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Invoices.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Invoices.php
@@ -127 +127 @@
+			// FIX: esc_html( $invoice['hash'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="zbsi_hash" id="zbsi_hash" value="' . esc_attr( $invoice['hash'] ) . '" />';
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Quotes.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Quotes.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Quotes.php
@@ -182 +182 @@
+				// FIX: esc_html( $quote['hash'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="zbscq_hash" id="zbscq_hash" value="' . ( isset( $quote['hash'] ) ? esc_attr( $quote['hash'] ) : '' ) . '" />';
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -179 +179 @@
+							// FIX: esc_html( $transaction['ref'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="text" id="ref" name="zbst_ref" class="form-control" value="<?php echo esc_attr( isset( $transaction['ref'] ) ? $transaction['ref'] : zeroBSCRM_uniqueID() ); ?>" autocomplete="<?php echo esc_attr( jpcrm_disable_browser_autocomplete() ); ?>" /></td>
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -201 +201 @@
+									// FIX: esc_html( $transaction['parent'] )   /* or esc_attr / wp_kses_post depending on context */
 									<a href="<?php echo jpcrm_esc_link( 'edit', $transaction['parent'], ZBS_TYPE_TRANSACTION ); ?>" class="ui compact teal button" style="margin-left:10px"><?php echo esc_html( __( 'View Original Transaction', 'zero-bs-crm' ) ); ?></a>
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -241 +241 @@
+						// FIX: esc_html( $transaction['title'] )   /* or esc_attr / wp_kses_post depending on context */
 						<td><input id="title" type="text" name="zbst_title" value="<?php echo esc_attr( isset( $transaction['title'] ) ? $transaction['title'] : '' ); ?>" class="form-control widetext" autocomplete="<?php echo esc_attr( jpcrm_disable_browser_autocomplete() ); ?>" /></td>
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:246` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -246 +246 @@
+						// FIX: esc_html( $transaction['total'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control" type="text" id="total" name="zbst_total" value="<?php echo esc_attr( isset( $transaction['total'] ) ? $transaction['total'] : '0.00' ); ?>" class="form-control numbersOnly" autocomplete="<?php echo esc_attr( jpcrm_disable_browser_autocomplete() ); ?>" />
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:254` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -254 +254 @@
+						// FIX: esc_html( $transaction['date'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control" type="date" name="zbst_date_datepart" id="transactionDate" value="<?php echo isset( $transaction['date'] ) ? esc_attr( jpcrm_uts_to_date_str( $transaction['date'], 'Y-m-d' ) ) : ''; ?>" autocomplete="<?php echo esc_attr( jpcrm_disable_browser_autocomplete() ); ?>" >
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -258 +258 @@
+						// FIX: esc_html( $transaction['date'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input class="form-control" type="time" name="zbst_date_timepart" value="<?php echo isset( $transaction['date'] ) ? esc_attr( jpcrm_uts_to_time_str( $transaction['date'], 'H:i' ) ) : ''; ?>" autocomplete="<?php echo esc_attr( jpcrm_disable_browser_autocomplete() ); ?>" >
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -306 +306 @@
+								// FIX: esc_html( $transaction['date_paid'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="date" name="zbst_date_paid_datepart" value="<?php echo isset( $transaction['date_paid'] ) ? esc_attr( jpcrm_uts_to_date_str( $transaction['date_paid'], 'Y-m-d' ) ) : ''; ?>" autocomplete="<?php echo esc_attr( jpcrm_disable_browser_autocomplete() ); ?>" >
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:308` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -308 +308 @@
+								// FIX: esc_html( $transaction['date_paid'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="time" name="zbst_date_paid_timepart" value="<?php echo isset( $transaction['date_paid'] ) ? esc_attr( jpcrm_uts_to_time_str( $transaction['date_paid'], 'H:i' ) ) : ''; ?>" autocomplete="<?php echo esc_attr( jpcrm_disable_browser_autocomplete() ); ?>" >
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -318 +318 @@
+								// FIX: esc_html( $transaction['date_completed'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="date" name="zbst_date_completed_datepart" value="<?php echo isset( $transaction['date_completed'] ) ? esc_attr( jpcrm_uts_to_date_str( $transaction['date_completed'], 'Y-m-d' ) ) : ''; ?>" autocomplete="<?php echo esc_attr( jpcrm_disable_browser_autocomplete() ); ?>" >
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:320` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -320 +320 @@
+								// FIX: esc_html( $transaction['date_completed'] )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="time" name="zbst_date_completed_timepart" value="<?php echo isset( $transaction['date_completed'] ) ? esc_attr( jpcrm_uts_to_time_str( $transaction['date_completed'], 'H:i' ) ) : ''; ?>" autocomplete="<?php echo esc_attr( jpcrm_disable_browser_autocomplete() ); ?>" >
```

### ⚫ XSS — `includes/ZeroBSCRM.MetaBoxes3.Transactions.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
+++ b/includes/ZeroBSCRM.MetaBoxes3.Transactions.php
@@ -394 +394 @@
+									// FIX: esc_html( $transaction['invoice_id'] )   /* or esc_attr / wp_kses_post depending on context */
 									<div id="invoiceFieldWrap" style="position:relative;display:none;max-width:658px" class="assignInvToCust"><input style="max-width:200px" id="invoice_id" name="invoice_id" value="<?php echo esc_attr( isset( $transaction['invoice_id'] ) ? $transaction['invoice_id'] : '' ); ?>" class="form-control" autocomplete="<?php echo esc_attr( jpcrm_disable_browser_autocomplete() ); ?>" /></div>
```

---

```
======================================
Round Summary

Target:          zero-bs-crm
Version:         6.8.7
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      34  FalsePositives(x-verified): 27
Root Cause:      && move_uploaded_file( $_FILES['zbsc_profile-picture-file']['tmp_name'], $avatar
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
