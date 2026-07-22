# Vulnerability Scan Report — `all-in-one-wp-security-and-firewall` v5.4.9

- Generated: 2026-07-22 11:55:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `38ce37d24ac8e3415621bf4120499bd6f7c96506cbedfd63f8e7e3b83ed35497`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 8 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 21 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/wp-security-user-security-menu.php:219` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/admin/wp-security-user-security-menu.php
+++ b/admin/wp-security-user-security-menu.php
@@ -219 +219 @@
+				// FIX: esc_html( $nonce_user_cap_result )   /* or esc_attr / wp_kses_post depending on context */
 				die($nonce_user_cap_result->get_error_message());
```

### 🟠 HEADER_INJECTION — `classes/wp-security-process-renamed-login-page.php:139` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/classes/wp-security-process-renamed-login-page.php
+++ b/classes/wp-security-process-renamed-login-page.php
@@ -139 +139 @@
+			// FIX: strip CR/LF and sanitize before header( $hasher )
 			setcookie('wp-postpass_' . COOKIEHASH, $hasher->HashPassword(wp_unslash($_POST['post_password'])), $expire, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### 🟠 XSS — `includes/simba-tfa/simba-tfa.php:945` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/includes/simba-tfa/simba-tfa.php
+++ b/includes/simba-tfa/simba-tfa.php
@@ -945 +945 @@
+		// FIX: esc_html( $_POST['user'] )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_POST['user'])) die('Security check (2).');
```

### 🟠 XSS — `wp-security-core.php:721` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/wp-security-core.php
+++ b/wp-security-core.php
@@ -721 +721 @@
+			// FIX: esc_html( $_POST['format'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ($_POST['format'] < 2) die('Not permitted.');
```

### 🟡 XSS — `other-includes/wp-security-unlock-request.php:61` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-unlock-request.php
+++ b/other-includes/wp-security-unlock-request.php
@@ -61 +61 @@
+// FIX: esc_html( $sanitized_email )   /* or esc_attr / wp_kses_post depending on context */
 echo display_unlock_form($sanitized_email); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- pcp check ignore this
```

### 🟢 SSRF — `classes/wp-security-utility-api.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/wp-security-utility-api.php
+++ b/classes/wp-security-utility-api.php
@@ -71 +71 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, $request_args);
```

### 🔵 XSS — `includes/simba-tfa/includes/tfa_frontend.php:38` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/simba-tfa/includes/tfa_frontend.php
+++ b/includes/simba-tfa/includes/tfa_frontend.php
@@ -38 +38 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_POST) || empty($_POST['subaction']) || !isset($_POST['nonce']) || !is_user_logged_in() || !wp_verify_nonce($_POST['nonce'], 'tfa_frontend_nonce')) die('Security check');
```

### 🔵 XSS — `includes/simba-tfa/simba-tfa.php:895` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/simba-tfa/simba-tfa.php
+++ b/includes/simba-tfa/simba-tfa.php
@@ -895 +895 @@
+		// FIX: esc_html( $_POST['subaction'] )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_POST['subaction']) || empty($_POST['nonce']) || !is_user_logged_in() || !wp_verify_nonce($_POST['nonce'], 'tfa_shared_nonce')) die('Security check (3).');
```

### 🔵 HEADER_INJECTION — `other-includes/wp-security-rename-login-feature-pre-5-7.php:777` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-5-7.php
+++ b/other-includes/wp-security-rename-login-feature-pre-5-7.php
@@ -777 +777 @@
+		// FIX: strip CR/LF and sanitize before header( $hasher )
 		setcookie('wp-postpass_' . COOKIEHASH, $hasher->HashPassword(wp_unslash($_POST['post_password'])), $expire, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### 🔵 HEADER_INJECTION — `other-includes/wp-security-rename-login-feature-pre-5-7.php:917` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-5-7.php
+++ b/other-includes/wp-security-rename-login-feature-pre-5-7.php
@@ -917 +917 @@
+			// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 			setcookie($rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true);
```

### 🔵 HEADER_INJECTION — `other-includes/wp-security-rename-login-feature-pre-6-6.php:711` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-6-6.php
+++ b/other-includes/wp-security-rename-login-feature-pre-6-6.php
@@ -711 +711 @@
+		// FIX: strip CR/LF and sanitize before header( $hasher )
 		setcookie('wp-postpass_' . COOKIEHASH, $hasher->HashPassword(wp_unslash($_POST['post_password'])), $expire, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### 🔵 HEADER_INJECTION — `other-includes/wp-security-rename-login-feature-pre-6-6.php:861` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-6-6.php
+++ b/other-includes/wp-security-rename-login-feature-pre-6-6.php
@@ -861 +861 @@
+			// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 			setcookie($rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true);
```

### 🔵 HEADER_INJECTION — `other-includes/wp-security-rename-login-feature.php:799` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature.php
+++ b/other-includes/wp-security-rename-login-feature.php
@@ -799 +799 @@
+		// FIX: strip CR/LF and sanitize before header( $hasher )
 		setcookie('wp-postpass_' . COOKIEHASH, $hasher->HashPassword(wp_unslash($_POST['post_password'])), $expire, COOKIEPATH, COOKIE_DOMAIN, $secure);
```

### 🔵 HEADER_INJECTION — `other-includes/wp-security-rename-login-feature.php:956` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature.php
+++ b/other-includes/wp-security-rename-login-feature.php
@@ -956 +956 @@
+			// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 			setcookie($rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true);
```

### ⚪ SQLI — `admin/wp-security-list-locked-ip.php:211` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/wp-security-list-locked-ip.php
+++ b/admin/wp-security-list-locked-ip.php
@@ -211 +211 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 		$result = $wpdb->query("UPDATE $lockout_table SET `released` = UNIX_TIMESTAMP() WHERE `id` IN $id_list");
```

### ⚪ SQLI — `admin/wp-security-list-locked-ip.php:234` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/wp-security-list-locked-ip.php
+++ b/admin/wp-security-list-locked-ip.php
@@ -234 +234 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result = $wpdb->query($delete_command);
```

### ⚪ SQLI — `admin/wp-security-list-locked-ip.php:246` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/wp-security-list-locked-ip.php
+++ b/admin/wp-security-list-locked-ip.php
@@ -246 +246 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 			$result = $wpdb->query($delete_command);
```

### ⚪ HEADER_INJECTION — `other-includes/wp-security-rename-login-feature-pre-5-2.php:519` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-5-2.php
+++ b/other-includes/wp-security-rename-login-feature-pre-5-2.php
@@ -519 +519 @@
+	// FIX: strip CR/LF and sanitize before header( $hasher )
 	setcookie('wp-postpass_' . COOKIEHASH, $hasher->HashPassword(wp_unslash($_POST['post_password'])), $expire, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `other-includes/wp-security-rename-login-feature-pre-5-7.php:1335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (auth, capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-5-7.php
+++ b/other-includes/wp-security-rename-login-feature-pre-5-7.php
@@ -1335 +1335 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
 				wp_redirect($redirect_to);
```

### ⚫ XSS — `admin/general/wp-security-list-table.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/general/wp-security-list-table.php
+++ b/admin/general/wp-security-list-table.php
@@ -402 +402 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr(sanitize_text_field(wp_unslash($_REQUEST['orderby']))) . '" />';
```

### ⚫ XSS — `admin/general/wp-security-list-table.php:405` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/general/wp-security-list-table.php
+++ b/admin/general/wp-security-list-table.php
@@ -405 +405 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr(sanitize_text_field(wp_unslash($_REQUEST['order']))) . '" />';
```

### ⚫ XSS — `admin/general/wp-security-list-table.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/general/wp-security-list-table.php
+++ b/admin/general/wp-security-list-table.php
@@ -408 +408 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr(sanitize_text_field(wp_unslash($_REQUEST['post_mime_type']))) . '" />';
```

### ⚫ XSS — `admin/general/wp-security-list-table.php:411` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/general/wp-security-list-table.php
+++ b/admin/general/wp-security-list-table.php
@@ -411 +411 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr(sanitize_text_field(wp_unslash($_REQUEST['detached']))) . '" />';
```

### ⚫ XSS — `includes/simba-tfa/providers/totp/loader.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/simba-tfa/providers/totp/loader.php
+++ b/includes/simba-tfa/providers/totp/loader.php
@@ -250 +250 @@
+			// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 			<form method="post" action="<?php print esc_url(add_query_arg('settings-updated', 'true', $_SERVER['REQUEST_URI'])); ?>">
```

### ⚫ OPEN_REDIRECT — `includes/simba-tfa/providers/totp/loader.php:321` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/simba-tfa/providers/totp/loader.php
+++ b/includes/simba-tfa/providers/totp/loader.php
@@ -321 +321 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 			wp_redirect(esc_url_raw($url));
```

### ⚫ SQLI — `includes/simba-tfa/simba-tfa.php:1258` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/simba-tfa/simba-tfa.php
+++ b/includes/simba-tfa/simba-tfa.php
@@ -1258 +1258 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $user )   /* never interpolate raw */
 			$user = $wpdb->get_row($wpdb->prepare("SELECT ID, user_email from ".$wpdb->users." WHERE user_login=%s", $params['log']));
```

### ⚫ SQLI — `includes/simba-tfa/simba-tfa.php:1473` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/simba-tfa/simba-tfa.php
+++ b/includes/simba-tfa/simba-tfa.php
@@ -1473 +1473 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $response )   /* never interpolate raw */
 			$response = $wpdb->get_row($wpdb->prepare("SELECT ID, user_registered from ".$wpdb->users." WHERE user_login=%s", $params['log']));
```

### ⚫ XSS — `includes/simba-tfa/templates/user-settings.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/simba-tfa/templates/user-settings.php
+++ b/includes/simba-tfa/templates/user-settings.php
@@ -32 +32 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form method="post" action="<?php print esc_url(add_query_arg('settings-updated', 'true', isset($_SERVER['REQUEST_URI']) ? sanitize_url(wp_unslash($_SERVER['REQUEST_URI'])) : '')); ?>">
```

### ⚫ XSS — `other-includes/wp-security-rename-login-feature-pre-5-7.php:685` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-5-7.php
+++ b/other-includes/wp-security-rename-login-feature-pre-5-7.php
@@ -685 +685 @@
+			// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr($redirect_to); ?>" />
```

### ⚫ XSS — `other-includes/wp-security-rename-login-feature-pre-5-7.php:883` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-5-7.php
+++ b/other-includes/wp-security-rename-login-feature-pre-5-7.php
@@ -883 +883 @@
+			// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr($redirect_to); ?>" />
```

### ⚫ XSS — `other-includes/wp-security-rename-login-feature-pre-5-7.php:1102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-5-7.php
+++ b/other-includes/wp-security-rename-login-feature-pre-5-7.php
@@ -1102 +1102 @@
+				// FIX: esc_html( $user_email )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="email" name="user_email" id="user_email" class="input" value="<?php echo esc_attr(wp_unslash($user_email)); ?>" size="25" />
```

### ⚫ XSS — `other-includes/wp-security-rename-login-feature-pre-5-7.php:1117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-5-7.php
+++ b/other-includes/wp-security-rename-login-feature-pre-5-7.php
@@ -1117 +1117 @@
+			// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect_to" value="<?php echo esc_attr($redirect_to); ?>" />
```

### ⚫ XSS — `other-includes/wp-security-rename-login-feature-pre-5-7.php:1458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-5-7.php
+++ b/other-includes/wp-security-rename-login-feature-pre-5-7.php
@@ -1458 +1458 @@
+					// FIX: esc_html( $redirect_to )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="redirect_to" value="<?php echo esc_attr($redirect_to); ?>" />
```

### ⚫ XSS — `other-includes/wp-security-rename-login-feature-pre-6-6.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-6-6.php
+++ b/other-includes/wp-security-rename-login-feature-pre-6-6.php
@@ -356 +356 @@
+						// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="redirect_to" value="<?php echo esc_attr(esc_url_raw(wp_unslash($_GET['redirect_to']))); ?>" />
```

### ⚫ XSS — `other-includes/wp-security-rename-login-feature-pre-6-6.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-6-6.php
+++ b/other-includes/wp-security-rename-login-feature-pre-6-6.php
@@ -360 +360 @@
+						// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="action" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_GET['action']))); ?>" />
```

### ⚫ HEADER_INJECTION — `other-includes/wp-security-rename-login-feature-pre-6-6.php:484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature-pre-6-6.php
+++ b/other-includes/wp-security-rename-login-feature-pre-6-6.php
@@ -484 +484 @@
+	// FIX: strip CR/LF and sanitize before header( $_GET['wp_lang'] )
 	setcookie('wp_lang', sanitize_text_field(wp_unslash($_GET['wp_lang'])), 0, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);
```

### ⚫ XSS — `other-includes/wp-security-rename-login-feature.php:416` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature.php
+++ b/other-includes/wp-security-rename-login-feature.php
@@ -416 +416 @@
+						// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="redirect_to" value="<?php echo esc_url_raw($_GET['redirect_to']); ?>" />
```

### ⚫ XSS — `other-includes/wp-security-rename-login-feature.php:420` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature.php
+++ b/other-includes/wp-security-rename-login-feature.php
@@ -420 +420 @@
+						// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="action" value="<?php echo esc_attr(sanitize_text_field(wp_unslash($_GET['action']))); ?>" />
```

### ⚫ HEADER_INJECTION — `other-includes/wp-security-rename-login-feature.php:546` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/other-includes/wp-security-rename-login-feature.php
+++ b/other-includes/wp-security-rename-login-feature.php
@@ -546 +546 @@
+	// FIX: strip CR/LF and sanitize before header( $_GET['wp_lang'] )
 	setcookie('wp_lang', sanitize_text_field($_GET['wp_lang']), 0, COOKIEPATH, COOKIE_DOMAIN, $secure);
```

---

```
======================================
Round Summary

Target:          all-in-one-wp-security-and-firewall
Version:         5.4.9
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      18  FalsePositives(x-verified): 21
Root Cause:      die($nonce_user_cap_result->get_error_message());
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
