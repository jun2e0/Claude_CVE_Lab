# Vulnerability Scan Report — `loginizer` v2.0.8

- Generated: 2026-07-17 02:45:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `75e63908d3a797203276c73ba8386950aff4e42e8b8d1ddb90c3dfa68bcb0708`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 10 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `main/settings/dashboard.php:252` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/main/settings/dashboard.php
+++ b/main/settings/dashboard.php
@@ -252 +252 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<tr>
```

### 🟡 XSS — `main/settings/security.php:799` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/main/settings/security.php
+++ b/main/settings/security.php
@@ -799 +799 @@
+// FIX: esc_html( $_user )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="text" size="30" value="'.$_user.'" name="lz_bl_users[]" class="lz_bl_users" />';
```

### 🟡 XSS — `main/settings/security.php:864` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/main/settings/security.php
+++ b/main/settings/security.php
@@ -864 +864 @@
+// FIX: esc_html( $_domain )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="text" size="30" value="'.$_domain.'" name="lz_bl_domains[]" class="lz_bl_domains" />';
```

### 🔵 XSS — `main/settings/2fa.php:486` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/settings/2fa.php
+++ b/main/settings/2fa.php
@@ -486 +486 @@
+					// FIX: esc_html( $_POST['lz_2fa_email_sub'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="40" value="<?php echo lz_htmlizer(!empty($_POST['lz_2fa_email_sub']) ? stripslashes($_POST['lz_2fa_email_sub']) : (empty($lz_options['2fa_email_sub']) ? '' : $lz_options['2fa_email_sub'])); ?>" name="lz_2fa_email_sub" />
```

### 🔵 XSS — `main/settings/2fa.php:496` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/settings/2fa.php
+++ b/main/settings/2fa.php
@@ -496 +496 @@
+					// FIX: esc_html( $_POST['lz_2fa_email_msg'] )   /* or esc_attr / wp_kses_post depending on context */
 					<textarea rows="10" name="lz_2fa_email_msg"><?php echo lz_htmlizer(!empty($_POST['lz_2fa_email_msg']) ? stripslashes($_POST['lz_2fa_email_msg']) : (empty($lz_options['2fa_email_msg']) ? '' : $lz_options['2fa_email_msg'])); ?></textarea>
```

### 🔵 LFI — `main/settings/brute-force.php:353` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/settings/brute-force.php
+++ b/main/settings/brute-force.php
@@ -353 +353 @@
+					// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 					$file = fopen($_FILES['lz_import_file_csv']['tmp_name'], "r");
```

### 🔵 XSS — `main/settings/passwordless.php:128` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/settings/passwordless.php
+++ b/main/settings/passwordless.php
@@ -128 +128 @@
+					// FIX: esc_html( $_POST['lz_passwordless_sub'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="40" value="<?php echo lz_htmlizer(!empty($_POST['lz_passwordless_sub']) ? stripslashes($_POST['lz_passwordless_sub']) : (empty($lz_options['passwordless_sub']) ? '' : $lz_options['passwordless_sub'])); ?>" name="lz_passwordless_sub" id="lz_passwordless_sub" />
```

### 🔵 XSS — `main/settings/passwordless.php:138` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/settings/passwordless.php
+++ b/main/settings/passwordless.php
@@ -138 +138 @@
+					// FIX: esc_html( $_POST['lz_passwordless_msg'] )   /* or esc_attr / wp_kses_post depending on context */
 					<textarea rows="10" name="lz_passwordless_msg" id="lz_passwordless_msg"><?php echo lz_htmlizer(!empty($_POST['lz_passwordless_msg']) ? stripslashes($_POST['lz_passwordless_msg']) : (empty($lz_options['passwordless_msg']) ? '' : $lz_options['passwordless_msg'])); ?></textarea>
```

### 🔵 XSS — `main/settings/passwordless.php:159` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/settings/passwordless.php
+++ b/main/settings/passwordless.php
@@ -159 +159 @@
+					// FIX: esc_html( $_POST['lz_passwordless_redirect'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="40" value="<?php echo lz_htmlizer(!empty($_POST['lz_passwordless_redirect']) ? stripslashes($_POST['lz_passwordless_redirect']) : (empty($lz_options['passwordless_redirect']) ? '' : $lz_options['passwordless_redirect'])); ?>" name="lz_passwordless_redirect" id="lz_passwordless_redirect" />
```

### 🔵 XSS — `main/settings/security.php:571` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Both engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/settings/security.php
+++ b/main/settings/security.php
@@ -571 +571 @@
+					// FIX: esc_html( $_POST['wp_admin_msg'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" size="50" value="<?php echo lz_htmlizer(!empty($_POST['wp_admin_msg']) ? stripslashes($_POST['wp_admin_msg']) : (!empty($loginizer['wp_admin_msg']) ? $loginizer['wp_admin_msg'] : '')); ?>" name="wp_admin_msg" id="lz_wp_admin_msg" />
```

### 🔵 XSS — `main/settings/security.php:904` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/settings/security.php
+++ b/main/settings/security.php
@@ -904 +904 @@
+					// FIX: esc_html( $_POST['limit_session'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="checkbox" value="1" name="limit_session[enable]" <?php echo (!empty($_POST['limit_session']['enable']) || (!empty($loginizer['limit_session']['enable']))) ? 'checked' : false; ?> />
```

### 🔵 XSS — `main/settings/security.php:912` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/settings/security.php
+++ b/main/settings/security.php
@@ -912 +912 @@
+					// FIX: esc_html( $_POST['limit_session'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="radio" value="block" name="limit_session[type]" <?php echo ((!empty($_POST['limit_session']['type']) && $_POST['limit_session']['type'] == 'block') || (!empty($loginizer['limit_session']['type']) && $loginizer['limit_session']['type'] == 'block' ) ? 'checked' : false); ?> />
```

### 🔵 XSS — `main/settings/security.php:914` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/main/settings/security.php
+++ b/main/settings/security.php
@@ -914 +914 @@
+					// FIX: esc_html( $_POST['limit_session'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="radio" value="destroy" name="limit_session[type]" <?php echo ((!empty($_POST['limit_session']['type']) && $_POST['limit_session']['type'] == 'destroy') || (!empty($loginizer['limit_session']['type']) && $loginizer['limit_session']['type'] == 'destroy' ) ? 'checked' : false); ?> />
```

### ⚪ LFI — `lib/hybridauth/Thirdparty/OAuth/OAuthRequest.php:70` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/hybridauth/Thirdparty/OAuth/OAuthRequest.php
+++ b/lib/hybridauth/Thirdparty/OAuth/OAuthRequest.php
@@ -70 +70 @@
+                // FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
                 $post_data  = OAuthUtil::parse_parameters(file_get_contents(self::$POST_INPUT));
```

## Cross-verified false positives

### ⚫ XSS — `main/settings/brute-force.php:1158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings/brute-force.php
+++ b/main/settings/brute-force.php
@@ -1158 +1158 @@
+						// FIX: esc_html( $_POST['loginizer_login_mail_subject'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" size="40" value="<?php echo !empty($_POST['loginizer_login_mail_subject']) ? esc_html(wp_unslash($_POST['loginizer_login_mail_subject'])) : (empty($loginizer['login_mail']['subject']) ? '' : esc_html($loginizer['login_mail']['subject'])); ?>" name="loginizer_login_mail_subject" id="loginizer_login_mail_subject" />
```

### ⚫ XSS — `main/settings/brute-force.php:1172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings/brute-force.php
+++ b/main/settings/brute-force.php
@@ -1172 +1172 @@
+						// FIX: esc_html( $_POST['loginizer_login_mail_body'] )   /* or esc_attr / wp_kses_post depending on context */
 						<textarea rows="10" style="width:70%" name="loginizer_login_mail_body" id="loginizer_login_mail_body"><?php echo !empty($_POST['loginizer_login_mail_body']) ? esc_html(wp_unslash($_POST['loginizer_login_mail_body'])) : (empty($loginizer['login_mail']['body']) ? '' : esc_html($loginizer['login_mail']['body'])); ?></textarea>
```

### ⚫ XSS — `main/settings/security.php:924` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main/settings/security.php
+++ b/main/settings/security.php
@@ -924 +924 @@
+					// FIX: esc_html( $_POST['limit_session'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="number" min="1" max="10" size="20" value="<?php echo (!empty($_POST['limit_session']['count']) ? esc_attr($_POST['limit_session']['count']) : (!empty($loginizer['limit_session']['count']) ? esc_attr($loginizer['limit_session']['count']) : 1)); ?>" name="limit_session[count]" />
```

---

```
======================================
Round Summary

Target:          loginizer
Version:         2.0.8
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      14  FalsePositives(x-verified): 3
Root Cause:      echo '<tr>
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
