# Vulnerability Scan Report — `miniorange-discord-integration` v2.2.6

- Generated: 2026-08-27 04:11:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `796709aef708f77657f7b948f4c6c8068498db19bf009fd930450be4e7468851`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 29 |
| ⚫ likely_false_positive | 21 |

## Findings (candidates / confirmed)

### 🟢 PRIVILEGE_ESCALATION — `class-mo-discord-login-wid.php:822` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `set_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [second-order stored->read]: taint reaches set_role

**Suggested fix (diff):**

```diff
--- a/class-mo-discord-login-wid.php
+++ b/class-mo-discord-login-wid.php
@@ -822 +822 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $user->set_role( get_option( 'mo_dis_basic_role_mapping' ) );
```

### 🟢 AUTH_BYPASS — `mo-discord-login-functions.php:884` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `strcmp_secret`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [interprocedural (param $confirm_password/$password)]: taint reaches strcmp_secret

**Suggested fix (diff):**

```diff
--- a/mo-discord-login-functions.php
+++ b/mo-discord-login-functions.php
@@ -884 +884 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 } elseif ( strcmp( stripslashes( $password ), stripslashes( $confirm_password ) ) !== 0 ) {
```

### 🟢 PRIVILEGE_ESCALATION — `social_apps/mo-discord-configured-apps-funct.php:289` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `set_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [interprocedural (param $user_fullname); second-order stored->read]: taint reaches set_role

**Suggested fix (diff):**

```diff
--- a/social_apps/mo-discord-configured-apps-funct.php
+++ b/social_apps/mo-discord-configured-apps-funct.php
@@ -289 +289 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 $user->set_role( get_option( 'mo_dis_basic_role_mapping' ) );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:219` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -219 +219 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_fonawesome_load', isset( $_POST['mo_discord_fonawesome_load'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_fonawesome_load'] ) ) : 0 );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:220` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -220 +220 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_bootstrap_load', isset( $_POST['mo_discord_bootstrap_load'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_bootstrap_load'] ) ) : 0 );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:221` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -221 +221 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_login_theme', isset( $_POST['mo_discord_login_theme'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_login_theme'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:222` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -222 +222 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_login_custom_theme', isset( $_POST['mo_discord_login_custom_theme'] ) ? 'default' : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:223` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -223 +223 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_login_icon_custom_color', isset( $_POST['mo_login_icon_custom_color'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_login_icon_custom_color'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:224` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -224 +224 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_login_icon_space', isset( $_POST['mo_login_icon_space'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_login_icon_space'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:225` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -225 +225 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_login_icon_custom_width', isset( $_POST['mo_login_icon_custom_width'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_login_icon_custom_width'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:226` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -226 +226 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_login_icon_custom_height', isset( $_POST['mo_login_icon_custom_height'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_login_icon_custom_height'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:227` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -227 +227 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_login_icon_custom_boundary', isset( $_POST['mo_login_icon_custom_boundary'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_login_icon_custom_boundary'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:228` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -228 +228 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_login_icon_custom_size', isset( $_POST['mo_login_icon_custom_size'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_login_icon_custom_size'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:229` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -229 +229 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_login_discord_login_widget_customize_textcolor', isset( $_POST['mo_login_discord_login_widget_customize_textcolor'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_login_discord_login_widget_customize_textcolor'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -230 +230 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_login_widget_customize_text', isset( $_POST['mo_discord_login_widget_customize_text'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_login_widget_customize_text'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:231` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -231 +231 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_login_button_customize_text', isset( $_POST['mo_discord_login_button_customize_text'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_login_button_customize_text'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:232` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -232 +232 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_login_widget_customize_logout_name_text', isset( $_POST['mo_discord_login_widget_customize_logout_name_text'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_login_widget_customize_logout_name_text'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:233` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -233 +233 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_login_widget_customize_logout_text', isset( $_POST['mo_discord_login_widget_customize_logout_text'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_login_widget_customize_logout_text'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -234 +234 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_default_login_enable', isset( $_POST['mo_discord_default_login_enable'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_default_login_enable'] ) ) : 0 );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:235` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -235 +235 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_default_register_enable', isset( $_POST['mo_discord_default_register_enable'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_default_register_enable'] ) ) : 0 );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:245` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -245 +245 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_attr_username', isset( $_POST['mo_discord_attr_username'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_attr_username'] ) ) : 0 );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:246` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -246 +246 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_attr_email', isset( $_POST['mo_discord_attr_email'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_attr_email'] ) ) : 0 );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:247` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -247 +247 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_attr_fname', isset( $_POST['mo_discord_attr_fname'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_attr_fname'] ) ) : 0 );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:248` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -248 +248 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_attr_lname', isset( $_POST['mo_discord_attr_lname'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_attr_lname'] ) ) : 0 );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:249` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -249 +249 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_discord_attr_display_name', isset( $_POST['mo_discord_attr_display_name'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_attr_display_name'] ) ) : 0 );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:257` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -257 +257 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					update_option( 'mo_dis_basic_role_mapping', isset( $_POST['mo_dis_basic_role_mapping'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_dis_basic_role_mapping'] ) ) : 'Subscriber' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:267` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -267 +267 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( 'mo_discord_login_redirect', isset( $_POST['mo_discord_login_redirect'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_login_redirect'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:268` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -268 +268 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( 'mo_discord_login_redirect_url', isset( $_POST['mo_discord_login_redirect_url'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_login_redirect_url'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:269` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -269 +269 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( 'mo_discord_relative_login_redirect_url', isset( $_POST['mo_discord_relative_login_redirect_url'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_relative_login_redirect_url'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:272` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -272 +272 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( 'mo_discord_logout_redirection_enable', isset( $_POST['mo_discord_logout_redirection_enable'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_logout_redirection_enable'] ) ) : 0 );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:273` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -273 +273 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( 'mo_discord_logout_redirect', isset( $_POST['mo_discord_logout_redirect'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_logout_redirect'] ) ) : '' );
```

### 🔵 OPTIONS_WRITE — `miniorange_discord_sso_settings.php:274` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/miniorange_discord_sso_settings.php
+++ b/miniorange_discord_sso_settings.php
@@ -274 +274 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option( 'mo_discord_logout_redirect_url', isset( $_POST['mo_discord_logout_redirect_url'] ) ? sanitize_text_field( wp_unslash( $_POST['mo_discord_logout_redirect_url'] ) ) : '' );
```

## Cross-verified false positives

### ⚫ XSS — `class-mo-discord-login-wid.php:518` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-mo-discord-login-wid.php
+++ b/class-mo-discord-login-wid.php
@@ -518 +518 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				var request_uri = '<?php echo esc_url( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ); ?>';
```

### ⚫ XSS — `class-mo-discord-login-wid.php:520` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-mo-discord-login-wid.php
+++ b/class-mo-discord-login-wid.php
@@ -520 +520 @@
+				// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 				var http_host = '<?php echo esc_attr( isset( $_SERVER['HTTP_HOST'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_HOST'] ) ) : '' ); ?>';
```

### ⚫ XSS — `social_apps/mo-discord-configured-apps-funct.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/social_apps/mo-discord-configured-apps-funct.php
+++ b/social_apps/mo-discord-configured-apps-funct.php
@@ -23 +23 @@
+			// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 			echo ( esc_attr( sanitize_text_field( $_REQUEST ) ) );//phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Ignoring nonce verification because we are fetching data from URL and not on form submission.
```

### ⚫ XSS — `view/config_apps/mo-discord-config-apps.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/config_apps/mo-discord-config-apps.php
+++ b/view/config_apps/mo-discord-config-apps.php
@@ -56 +56 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						<p style="margin-bottom:auto">Do you want to use Discord login icons on any particular theme? Go to <a style="cursor: pointer" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'shortcodes' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">Shortcode Tab</a> . .</p>
```

### ⚫ XSS — `view/customise_social_icons/mo-discord-cust-icons.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/customise_social_icons/mo-discord-cust-icons.php
+++ b/view/customise_social_icons/mo-discord-cust-icons.php
@@ -47 +47 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						<label class="mo-discord-radio-container">Custom background<a style="left: 1%; position: relative; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">PRO</a>
```

### ⚫ XSS — `view/customise_social_icons/mo-discord-cust-icons.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/customise_social_icons/mo-discord-cust-icons.php
+++ b/view/customise_social_icons/mo-discord-cust-icons.php
@@ -54 +54 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						<label class="mo-discord-radio-container">White<a style="left: 1%; position: relative; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">PRO</a>
```

### ⚫ XSS — `view/customise_social_icons/mo-discord-cust-icons.php:221` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/customise_social_icons/mo-discord-cust-icons.php
+++ b/view/customise_social_icons/mo-discord-cust-icons.php
@@ -221 +221 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<b style="font-size: 17px;">Custom CSS<a style="left: 1%; position: relative; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">PRO</a></b>
```

### ⚫ XSS — `view/discord_integration/mo-dis-discord-res.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/discord_integration/mo-dis-discord-res.php
+++ b/view/discord_integration/mo-dis-discord-res.php
@@ -106 +106 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<br><br> <label style="cursor: auto" class="mo_discord_note_style">&nbsp;&nbsp;These features are available in premium version only. To know more about the premium plugin <a target="_blank" href="https://plugins.miniorange.com/discord-wordpress-single-sign-on-integration">click here</a>.  <a style="left: 1%; position: relative; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">PRO</a>&nbsp;&nbsp;</label>
```

### ⚫ XSS — `view/discord_integration/mo-dis-discord-res.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/discord_integration/mo-dis-discord-res.php
+++ b/view/discord_integration/mo-dis-discord-res.php
@@ -111 +111 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		var temp = jQuery("<a style=\"left: 1%; padding:4px; position: relative; text-decoration: none\" class=\"mo-discord-premium\" href=\"<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>\">PRO</a>");
```

### ⚫ XSS — `view/discord_integration/mo-dis-discord-role-map.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/discord_integration/mo-dis-discord-role-map.php
+++ b/view/discord_integration/mo-dis-discord-role-map.php
@@ -52 +52 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a style="left: 1%; position: relative; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">
```

### ⚫ XSS — `view/discord_integration/mo-dis-discord-role-map.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/discord_integration/mo-dis-discord-role-map.php
+++ b/view/discord_integration/mo-dis-discord-role-map.php
@@ -61 +61 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		var temp = jQuery("<a style=\"left: 1%; padding:4px; position: relative; text-decoration: none\" class=\"mo-discord-premium\" href=\"<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>\">PRO</a>");
```

### ⚫ XSS — `view/discord_integration/mo-dis-discord-role-map.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/discord_integration/mo-dis-discord-role-map.php
+++ b/view/discord_integration/mo-dis-discord-role-map.php
@@ -115 +115 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				<br><br> <label style="cursor: auto" class="mo_discord_note_style">&nbsp;&nbsp;&nbsp;&nbsp;These features are available in premium version only. To know more about the premium plugin <a target="_blank" href="https://plugins.miniorange.com/discord-wordpress-single-sign-on-integration">click here</a>.  <a style="left: 1%; position: relative; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">PRO</a></label>
```

### ⚫ XSS — `view/discord_integration/mo-dis-discord-role-map.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/discord_integration/mo-dis-discord-role-map.php
+++ b/view/discord_integration/mo-dis-discord-role-map.php
@@ -121 +121 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		var temp = jQuery("<a style=\"left: 1%; padding:4px; position: relative; text-decoration: none\" class=\"mo-discord-premium\" href=\"<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>\">PRO</a>");
```

### ⚫ XSS — `view/discord_integration/mo-dis-discord-role-map.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/discord_integration/mo-dis-discord-role-map.php
+++ b/view/discord_integration/mo-dis-discord-role-map.php
@@ -168 +168 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				<br> <label style="cursor: auto" class="mo_discord_note_style">&nbsp;&nbsp;&nbsp;&nbsp;These features are available in premium version only. To know more about the premium plugin <a target="_blank" href="https://plugins.miniorange.com/discord-wordpress-single-sign-on-integration">click here</a>.  <a style="left: 1%; position: relative; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">PRO</a></label>
```

### ⚫ XSS — `view/discord_integration/mo-dis-discord-role-map.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/discord_integration/mo-dis-discord-role-map.php
+++ b/view/discord_integration/mo-dis-discord-role-map.php
@@ -174 +174 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		var temp = jQuery("<a style=\"left: 1%; padding:4px; position: relative; text-decoration: none\" class=\"mo-discord-premium\" href=\"<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>\">PRO</a>");
```

### ⚫ XSS — `view/discord_integration/mo-dis-discord-role-map.php:318` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/discord_integration/mo-dis-discord-role-map.php
+++ b/view/discord_integration/mo-dis-discord-role-map.php
@@ -318 +318 @@
+				// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 				<label style="cursor: auto" class="mo_discord_note_style">&nbsp;&nbsp;&nbsp;&nbsp;These features are available in premium version only. To know more about the premium plugin <a target="_blank" href="https://plugins.miniorange.com/discord-wordpress-single-sign-on-integration">click here</a>.  <a style="left: 1%; position: relative; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">PRO</a></label>
```

### ⚫ XSS — `view/link_discord_account/mo-link-discord-account.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/link_discord_account/mo-link-discord-account.php
+++ b/view/link_discord_account/mo-link-discord-account.php
@@ -62 +62 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<br><br> <label style="cursor: auto" class="mo_discord_note_style">&nbsp;&nbsp;These features are available in premium version only. To know more about the premium plugin <a target="_blank" href="https://plugins.miniorange.com/discord-wordpress-single-sign-on-integration">click here</a>.  <a style="left: 1%; position: relative; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">PRO</a>&nbsp;&nbsp;</label>
```

### ⚫ XSS — `view/link_discord_account/mo-link-discord-account.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/link_discord_account/mo-link-discord-account.php
+++ b/view/link_discord_account/mo-link-discord-account.php
@@ -67 +67 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		var temp = jQuery("<a style=\"left: 1%; padding:4px; position: relative; text-decoration: none\" class=\"mo-discord-premium\" href=\"<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>\">PRO</a>");
```

### ⚫ XSS — `view/profile/mo-discord-profile.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/profile/mo-discord-profile.php
+++ b/view/profile/mo-discord-profile.php
@@ -90 +90 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<br/><label style="cursor: auto"><a href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">Click here</a> to check our <a style="left: 1%; position: static; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">PRO</a> plans</label>
```

### ⚫ XSS — `view/woocommerce-integration/mo-woocommerce-integration.php:67` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/woocommerce-integration/mo-woocommerce-integration.php
+++ b/view/woocommerce-integration/mo-woocommerce-integration.php
@@ -67 +67 @@
+					// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 					<a style="left: 1%; position: relative; text-decoration: none" class="mo-discord-premium" href="<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>">
```

### ⚫ XSS — `view/woocommerce-integration/mo-woocommerce-integration.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/woocommerce-integration/mo-woocommerce-integration.php
+++ b/view/woocommerce-integration/mo-woocommerce-integration.php
@@ -75 +75 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		var temp = jQuery("<a style=\"left: 1%; padding:4px; position: relative; text-decoration: none\" class=\"mo-discord-premium\" href=\"<?php echo esc_url( add_query_arg( array( 'tab' => 'licensing_plans' ), isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ) ); ?>\">PRO</a>");
```

---

```
======================================
Round Summary

Target:          miniorange-discord-integration
Version:         2.2.6
Finding:         privilege_escalation via set_role
Status:          likely_true_positive_dataflow
Candidates:      32  FalsePositives(x-verified): 21
Root Cause:      $user->set_role( get_option( 'mo_dis_basic_role_mapping' ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
