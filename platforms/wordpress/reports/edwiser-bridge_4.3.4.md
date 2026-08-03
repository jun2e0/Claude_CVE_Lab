# Vulnerability Scan Report — `edwiser-bridge` v4.3.4

- Generated: 2026-08-03 07:46:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `82a4315ea5b108742d3cc27123a1273212d440436e7322612f90633c58d39ed3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 20 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 10 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `admin/settings/class-eb-settings-templates.php:107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-eb-settings-templates.php
+++ b/admin/settings/class-eb-settings-templates.php
@@ -107 +107 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('eb_enabled_templates', $_POST['eb_enabled_templates']);
```

### 🟠 OPTIONS_WRITE — `admin/settings/class-eb-settings-templates.php:113` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-eb-settings-templates.php
+++ b/admin/settings/class-eb-settings-templates.php
@@ -113 +113 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option($option_name, $option_value);
```

### 🟡 SQLI — `includes/class-eb-custom-list-table.php:214` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-eb-custom-list-table.php
+++ b/includes/class-eb-custom-list-table.php
@@ -214 +214 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $stmt ); // @codingStandardsIgnoreLine
```

### 🟢 DESERIALIZE — `admin/class-eb-settings-ajax-initiater.php:243` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/admin/class-eb-settings-ajax-initiater.php
+++ b/admin/class-eb-settings-ajax-initiater.php
@@ -243 +243 @@
+// FIX: json_decode($connection) OR unserialize($connection, ['allowed_classes' => false])
 $connection = maybe_unserialize( get_option( 'eb_connection', true ) );
```

### 🟢 OPTIONS_WRITE — `admin/class-eb-settings-ajax-initiater.php:244` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-eb-settings-ajax-initiater.php
+++ b/admin/class-eb-settings-ajax-initiater.php
@@ -244 +244 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_connection', array( 'eb_url' => $connection['eb_url'], 'eb_access_token' => trim( $token ) ) );
```

### 🟢 OPTIONS_WRITE — `admin/class-eb-settings-ajax-initiater.php:700` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-eb-settings-ajax-initiater.php
+++ b/admin/class-eb-settings-ajax-initiater.php
@@ -700 +700 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_general', $general_settings );
```

### 🟢 OPTIONS_WRITE — `admin/settings/class-eb-settings-templates.php:127` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-eb-settings-templates.php
+++ b/admin/settings/class-eb-settings-templates.php
@@ -127 +127 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($option_name, $value);
```

### 🟢 OPTIONS_WRITE — `admin/settings/class-eb-settings-templates.php:152` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/settings/class-eb-settings-templates.php
+++ b/admin/settings/class-eb-settings-templates.php
@@ -152 +152 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('eb_general', $eb_general);
```

### 🟢 OPTIONS_WRITE — `admin/setup-wizard/class-eb-setup-wizard-functions.php:492` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/setup-wizard/class-eb-setup-wizard-functions.php
+++ b/admin/setup-wizard/class-eb-setup-wizard-functions.php
@@ -492 +492 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_setup_data', $setup_data );
```

### 🟢 OPTIONS_WRITE — `admin/setup-wizard/class-eb-setup-wizard-functions.php:502` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/setup-wizard/class-eb-setup-wizard-functions.php
+++ b/admin/setup-wizard/class-eb-setup-wizard-functions.php
@@ -502 +502 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_connection', $url );
```

### 🟢 OPTIONS_WRITE — `admin/setup-wizard/class-eb-setup-wizard-functions.php:512` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/setup-wizard/class-eb-setup-wizard-functions.php
+++ b/admin/setup-wizard/class-eb-setup-wizard-functions.php
@@ -512 +512 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_connection', $url );
```

### 🟢 OPTIONS_WRITE — `admin/setup-wizard/class-eb-setup-wizard-functions.php:518` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/setup-wizard/class-eb-setup-wizard-functions.php
+++ b/admin/setup-wizard/class-eb-setup-wizard-functions.php
@@ -518 +518 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_general', $general_settings );
```

### 🟢 OPTIONS_WRITE — `admin/setup-wizard/class-eb-setup-wizard-functions.php:533` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/setup-wizard/class-eb-setup-wizard-functions.php
+++ b/admin/setup-wizard/class-eb-setup-wizard-functions.php
@@ -533 +533 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_general', $general_settings );
```

### 🟢 OPTIONS_WRITE — `admin/setup-wizard/class-eb-setup-wizard-functions.php:556` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/setup-wizard/class-eb-setup-wizard-functions.php
+++ b/admin/setup-wizard/class-eb-setup-wizard-functions.php
@@ -556 +556 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_sso_settings_general', $old_sso_settings );
```

### 🟢 OPTIONS_WRITE — `admin/setup-wizard/class-eb-setup-wizard-functions.php:579` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/setup-wizard/class-eb-setup-wizard-functions.php
+++ b/admin/setup-wizard/class-eb-setup-wizard-functions.php
@@ -579 +579 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_general', $general_settings );
```

### 🟢 OPTIONS_WRITE — `admin/setup-wizard/class-eb-setup-wizard-functions.php:594` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/setup-wizard/class-eb-setup-wizard-functions.php
+++ b/admin/setup-wizard/class-eb-setup-wizard-functions.php
@@ -594 +594 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_setup_data', $setup_data );
```

### 🟢 OPTIONS_WRITE — `admin/setup-wizard/class-eb-setup-wizard-functions.php:896` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/setup-wizard/class-eb-setup-wizard-functions.php
+++ b/admin/setup-wizard/class-eb-setup-wizard-functions.php
@@ -896 +896 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_setup_data', $setup_data );
```

### 🟢 AUTH_BYPASS — `includes/api/class-eb-blocks-user-account-api.php:579` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/includes/api/class-eb-blocks-user-account-api.php
+++ b/includes/api/class-eb-blocks-user-account-api.php
@@ -579 +579 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 wp_set_current_user($user->ID);
```

### 🟢 DESERIALIZE — `includes/api/class-eb-external-api-endpoint.php:121` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/api/class-eb-external-api-endpoint.php
+++ b/includes/api/class-eb-external-api-endpoint.php
@@ -121 +121 @@
+// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 $settings = maybe_unserialize( get_option( 'eb_connection' ) );
```

### 🟢 SSRF — `includes/class-eb-admin-notice-handler.php:43` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-eb-admin-notice-handler.php
+++ b/includes/class-eb-admin-notice-handler.php
@@ -43 +43 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response        = wp_remote_post($request_url);
```

### 🟢 OPTIONS_WRITE — `includes/class-eb-admin-notice-handler.php:1031` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-eb-admin-notice-handler.php
+++ b/includes/class-eb-admin-notice-handler.php
@@ -1031 +1031 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('eb_general', $general_settings);
```

### 🟢 OPTIONS_WRITE — `includes/eb-core-functions.php:112` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $eb_general_settings/$option_value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/eb-core-functions.php
+++ b/includes/eb-core-functions.php
@@ -112 +112 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'eb_general', $eb_general_settings );
```

### 🟢 AUTH_BYPASS — `public/class-eb-frontend-form-handler.php:108` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_signon`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [second-order stored->read]: taint reaches wp_signon

**Suggested fix (diff):**

```diff
--- a/public/class-eb-frontend-form-handler.php
+++ b/public/class-eb-frontend-form-handler.php
@@ -108 +108 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 $user                   = wp_signon( apply_filters( 'eb_login_credentials', $creds ), $secure_cookie );
```

### 🔵 XSS — `public/templates/account/edit-user-profile.php:57` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** auth, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/templates/account/edit-user-profile.php
+++ b/public/templates/account/edit-user-profile.php
@@ -57 +57 @@
+						// FIX: esc_html( $eb_msgs )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<p class="eb-error">' . implode( '<br />', array_map( 'esc_html', $eb_msgs ) ) . '</p>';
```

### ⚪ OPTIONS_WRITE — `admin/class-eb-email-template.php:441` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-eb-email-template.php
+++ b/admin/class-eb-email-template.php
@@ -441 +441 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $tempalte_name . '_notify_allow', $notify_allow );
```

### ⚪ OPTIONS_WRITE — `admin/class-eb-email-template.php:452` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-eb-email-template.php
+++ b/admin/class-eb-email-template.php
@@ -452 +452 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $tempalte_name . '_bcc_email', $notify_allow );
```

## Cross-verified false positives

### ⚫ SSRF — `public/class-eb-frontend-form-handler.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/public/class-eb-frontend-form-handler.php
+++ b/public/class-eb-frontend-form-handler.php
@@ -83 +83 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response      = wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify?secret=' . urlencode( $secret ) . '&response=' . urlencode( $captcha ) ); // @codingStandardsIgnoreLine
```

### ⚫ SSRF — `public/class-eb-frontend-form-handler.php:208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/public/class-eb-frontend-form-handler.php
+++ b/public/class-eb-frontend-form-handler.php
@@ -208 +208 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response      = wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify?secret=' . urlencode( $secret ) . '&response=' . urlencode( $captcha ) ); // @codingStandardsIgnoreLine
```

### ⚫ XSS — `admin/class-eb-email-template.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-eb-email-template.php
+++ b/admin/class-eb-email-template.php
@@ -106 +106 @@
+					// FIX: esc_html( $tmpl_name )   /* or esc_attr / wp_kses_post depending on context */
 					<h3 id="eb-email-template-name"><?php echo esc_html( $tmpl_name ); ?></h3>
```

### ⚫ XSS — `admin/class-eb-email-template.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-eb-email-template.php
+++ b/admin/class-eb-email-template.php
@@ -117 +117 @@
+									// FIX: esc_html( $from_name )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="text" name="eb_email_from_name" id="eb_email_from_name" value="<?php echo esc_html( $from_name ); ?>" class="eb-email-input" title="<?php esc_html_e( 'Enter name here to use as the form name in email sent from site using Edwisaer plugins', 'edwiser-bridge' ); ?>" placeholder="<?php esc_attr_e( 'Enter from name', 'edwiser-bridge' ); ?>"/>
```

### ⚫ XSS — `admin/class-eb-email-template.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-eb-email-template.php
+++ b/admin/class-eb-email-template.php
@@ -141 +141 @@
+									// FIX: esc_html( $bcc_email )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="text" value="<?php echo esc_html( $bcc_email ); ?>" name="eb_bcc_email" id="eb_bcc_email" class="eb-email-input"/>
```

### ⚫ XSS — `admin/class-eb-email-template.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-eb-email-template.php
+++ b/admin/class-eb-email-template.php
@@ -195 +195 @@
+					// FIX: esc_html( $tmpl_id )   /* or esc_attr / wp_kses_post depending on context */
 					<li id='<?php echo esc_attr( $tmpl_id ); ?>' class='<?php echo esc_attr( $tml_list_class ); ?>'><?php echo esc_attr( $tmpl_name ); ?></li>
```

### ⚫ XSS — `admin/setup-wizard/class-eb-setup-wizard-functions.php:844` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/setup-wizard/class-eb-setup-wizard-functions.php
+++ b/admin/setup-wizard/class-eb-setup-wizard-functions.php
@@ -844 +844 @@
+							// FIX: esc_html( $step['name'] )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo esc_attr( $step['name'] ); ?>
```

### ⚫ XSS — `public/templates/account/edit-user-profile.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/account/edit-user-profile.php
+++ b/public/templates/account/edit-user-profile.php
@@ -54 +54 @@
+					// FIX: esc_html( $eb_msgs )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<p class="eb-success">' . esc_html( $eb_msgs ) . '</p>';
```

### ⚫ XSS — `public/templates/account/edit-user-profile.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/account/edit-user-profile.php
+++ b/public/templates/account/edit-user-profile.php
@@ -59 +59 @@
+						// FIX: esc_html( $eb_msgs )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<p class="eb-error">' . esc_html( $eb_msgs ) . '</p>';
```

### ⚫ XSS — `public/templates/account/edit-user-profile.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/account/edit-user-profile.php
+++ b/public/templates/account/edit-user-profile.php
@@ -62 +62 @@
+					// FIX: esc_html( $eb_msgs )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<p class="eb-error">' . esc_html( $eb_msgs ) . '</p>';
```

---

```
======================================
Round Summary

Target:          edwiser-bridge
Version:         4.3.4
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      26  FalsePositives(x-verified): 10
Root Cause:      update_option('eb_enabled_templates', $_POST['eb_enabled_templates']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
