# Vulnerability Scan Report — `oa-social-login` v5.10.0

- Generated: 2026-08-19 12:02:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c0f370c4ea6f53a9885d7a2b2d8462c30b3e5cc8915ca6a3e8e1008ca31abb39`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 PRIVILEGE_ESCALATION — `includes/user_interface.php:1104` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_user_role with no sanitizer/guard on the path. Dataflow: PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/includes/user_interface.php
+++ b/includes/user_interface.php
@@ -1104 +1104 @@
+                                // FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
                                 wp_update_user (array ('ID' => $user_data->ID, 'user_email' => $user_email));
```

### 🟢 SSRF — `includes/communication.php:710` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $options/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/communication.php
+++ b/includes/communication.php
@@ -710 +710 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($full_url, $args);
```

### 🟢 SSRF — `includes/communication.php:811` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $options/$url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/communication.php
+++ b/includes/communication.php
@@ -811 +811 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response =  wp_remote_get($url, $args);
```

### ⚪ XSS — `includes/admin.php:905` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -905 +905 @@
+                            // FIX: esc_html( $api_connection_handler )   /* or esc_attr / wp_kses_post depending on context */
                             echo(($api_connection_handler <> 'fsockopen') ? 'checked="checked"' : ''); ?> />
```

### ⚪ XSS — `includes/admin.php:913` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -913 +913 @@
+                            // FIX: esc_html( $api_connection_handler )   /* or esc_attr / wp_kses_post depending on context */
                             echo(($api_connection_handler == 'fsockopen') ? 'checked="checked"' : ''); ?> />
```

### ⚪ XSS — `includes/admin.php:927` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -927 +927 @@
+                            // FIX: esc_html( $api_connection_use_https )   /* or esc_attr / wp_kses_post depending on context */
                             echo($api_connection_use_https ? 'checked="checked"' : ''); ?> />
```

### ⚪ XSS — `includes/admin.php:935` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -935 +935 @@
+                            // FIX: esc_html( $api_connection_use_https )   /* or esc_attr / wp_kses_post depending on context */
                             echo(!$api_connection_use_https ? 'checked="checked"' : ''); ?> />
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin.php:404` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:oa_social_login_check_api_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax oa_social_login_admin_check_api_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/communication.php:345` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `login after lookup, nothing verified`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: login after lookup, nothing verified (HIGH) from LOOKUP in oa_social_login_callback - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/user_interface.php:1221` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler oa_social_login_request_email_cancel is [PUBLIC | HIGH] with guard=request_email_cancel- and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/user_interface.php:1179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/user_interface.php
+++ b/includes/user_interface.php
@@ -1179 +1179 @@
+                                            // FIX: esc_html( $_POST ['oa_social_login_email'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <input type="text" name="oa_social_login_email" class="oa_social_login_confirm_text" value="<?php /* phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped */ echo (!empty ($_POST ['oa_social_login_email']) ? oa_social_login_esc_attr ($_POST ['oa_social_login_email']) : ''); ?>" />
```

### ⚫ OPEN_REDIRECT — `includes/communication.php:549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/communication.php
+++ b/includes/communication.php
@@ -549 +549 @@
+                            // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
                             wp_redirect($redirect_to);
```

---

```
======================================
Round Summary

Target:          oa-social-login
Version:         5.10.0
Finding:         privilege_escalation via wp_insert_user_role
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 2
Root Cause:      wp_update_user (array ('ID' => $user_data->ID, 'user_email' => $user_email));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
