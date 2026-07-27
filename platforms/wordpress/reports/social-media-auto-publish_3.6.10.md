# Vulnerability Scan Report — `social-media-auto-publish` v3.6.10

- Generated: 2026-07-27 02:52:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `401d47bbd3bb11bfed52899c27722d57f63656ce98f05bf31391e5f9769a3b0b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 14 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/ajax-actions.php:123` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/ajax-actions.php
+++ b/admin/ajax-actions.php
@@ -123 +123 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟠 XSS — `admin/ajax-actions.php:207` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/ajax-actions.php
+++ b/admin/ajax-actions.php
@@ -207 +207 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟠 XSS — `admin/ajax-actions.php:246` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/ajax-actions.php
+++ b/admin/ajax-actions.php
@@ -246 +246 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟠 XSS — `admin/ajax-actions.php:286` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/ajax-actions.php
+++ b/admin/ajax-actions.php
@@ -286 +286 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟠 XSS — `admin/ajax-actions.php:308` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/ajax-actions.php
+++ b/admin/ajax-actions.php
@@ -308 +308 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟠 XSS — `admin/ajax-actions.php:330` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/ajax-actions.php
+++ b/admin/ajax-actions.php
@@ -330 +330 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟡 SSRF — `admin/authorization.php:45` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -45 +45 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($token_url,array('sslverify'=> $smap_sslverify));
```

### 🟡 SSRF — `admin/authorization.php:180` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -180 +180 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($token_url,array('sslverify'=> $smap_sslverify));
```

### 🔵 HEADER_INJECTION — `admin/authorization.php:462` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -462 +462 @@
+		// FIX: strip CR/LF and sanitize before header( $code_verifier )
 		setcookie("xyz_smap_code_verifier", $code_verifier, time() + 3600, "/");
```

### 🔵 HEADER_INJECTION — `admin/authorization.php:541` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -541 +541 @@
+		// FIX: strip CR/LF and sanitize before header( $state )
 		setcookie("xyz_smap_tb_session_state",$state,"0","/");
```

### 🔵 XSS — `admin/settings.php:963` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -963 +963 @@
+		 			     // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 		 			     <input type="hidden" value="<?php echo  (is_ssl() ? 'https://' : 'http://' ) . $_SERVER['HTTP_HOST']; ?>" id="parent_domain">
```

### 🔵 XSS — `admin/settings.php:974` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -974 +974 @@
+		 				// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 		 				<input type="hidden" value="<?php echo  (is_ssl() ? 'https://' : 'http://' ) . $_SERVER['HTTP_HOST']; ?>" id="parent_domain">
```

### 🔵 XSS — `admin/settings.php:1002` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -1002 +1002 @@
+		// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 		<span style="color: red;"><?php echo  (is_ssl() ? 'https://' : 'http://' ) . $_SERVER['HTTP_HOST']; ?></span>
```

### 🔵 XSS — `admin/settings.php:1337` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -1337 +1337 @@
+		     	// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 		     	<input type="hidden" value="<?php echo  (is_ssl() ? 'https://' : 'http://' ) . $_SERVER['HTTP_HOST']; ?>" id="parent_domain">
```

### 🔵 XSS — `admin/settings.php:1348` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -1348 +1348 @@
+ 				// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
  				<input type="hidden" value="<?php echo  (is_ssl() ? 'https://' : 'http://' ) . $_SERVER['HTTP_HOST']; ?>" id="parent_domain">
```

### 🔵 XSS — `admin/settings.php:1369` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -1369 +1369 @@
+            	// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
             	<span style="color: red;"><?php echo  (is_ssl() ? 'https://' : 'http://' ) . $_SERVER['HTTP_HOST']; ?></span>
```

### 🔵 XSS — `admin/settings.php:1904` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -1904 +1904 @@
+	 			     // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 	 			     <input type="hidden" value="<?php echo  (is_ssl() ? 'https://' : 'http://' ) . $_SERVER['HTTP_HOST']; ?>" id="parent_domain">
```

### 🔵 XSS — `admin/settings.php:1915` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -1915 +1915 @@
+	 				// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 	 				<input type="hidden" value="<?php echo  (is_ssl() ? 'https://' : 'http://' ) . $_SERVER['HTTP_HOST']; ?>" id="parent_domain">
```

### 🔵 XSS — `admin/settings.php:1930` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -1930 +1930 @@
+		// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 		<span style="color: red;"><?php echo  (is_ssl() ? 'https://' : 'http://' ) . $_SERVER['HTTP_HOST']; ?></span>
```

### 🔵 XSS — `admin/settings.php:1996` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -1996 +1996 @@
+			// FIX: esc_html( $xyz_smap_ln_signin_method )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="radio" name="xyz_smap_ln_signin_method" value="1" <?php  if($xyz_smap_ln_signin_method==1) echo 'checked';?>/> <?php _e('Sign In with LinkedIn','social-media-auto-publish'); ?>
```

### 🔵 XSS — `admin/settings.php:1998` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -1998 +1998 @@
+			// FIX: esc_html( $xyz_smap_ln_signin_method )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="radio" name="xyz_smap_ln_signin_method" value="0" <?php  if($xyz_smap_ln_signin_method==0) echo 'checked';?>/> <?php _e('Sign In with LinkedIn using OpenID Connect','social-media-auto-publish'); ?>
```

### 🔵 XSS — `admin/settings.php:2450` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -2450 +2450 @@
+		// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 		<span style="color: red;"><?php echo  (is_ssl() ? 'https://' : 'http://' ) . $_SERVER['HTTP_HOST']; ?></span>
```

## Cross-verified false positives

### ⚫ SSRF — `admin/authorization.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -72 +72 @@
+// FIX: wp_http_validate_url( $pp ) + host allowlist before the request
 $pp=wp_remote_get("https://graph.facebook.com/".XYZ_SMAP_FB_API_VERSION."/me/accounts?access_token=$access_token&limit=$limit&offset=$offset",array('sslverify'=> $smap_sslverify));
```

### ⚫ SSRF — `admin/authorization.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -199 +199 @@
+// FIX: wp_http_validate_url( $pp ) + host allowlist before the request
 $pp=wp_remote_get("https://graph.facebook.com/".XYZ_SMAP_IG_API_VERSION."/me/accounts?access_token=$access_token&limit=$limit&offset=$offset",array('sslverify'=> $smap_sslverify));
```

### ⚫ SSRF — `admin/authorization.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -233 +233 @@
+// FIX: wp_http_validate_url( $result ) + host allowlist before the request
 $result=wp_remote_get("https://graph.facebook.com/".XYZ_SMAP_IG_API_VERSION."/".($data[$i]->id)."?fields=instagram_business_account&access_token=".$access_token,array('sslverify'=> $smap_sslverify));
```

### ⚫ SSRF — `admin/authorization.php:416` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -416 +416 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($user_info_url, ['sslverify' => $smap_sslverify]);
```

### ⚫ SSRF — `admin/authorization.php:497` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -497 +497 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($token_url, [
```

### ⚫ SSRF — `admin/authorization.php:558` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -558 +558 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post("https://api.tumblr.com/v2/oauth2/token", [
```

### ⚫ SSRF — `admin/publish.php:973` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/publish.php
+++ b/admin/publish.php
@@ -973 +973 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($token_url,array('sslverify'=> $smap_sslverify));
```

### ⚫ SSRF — `admin/authorization.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -125 +125 @@
+		// FIX: wp_http_validate_url( $contentget ) + host allowlist before the request
 		$contentget=wp_remote_get($url,array('sslverify'=> $smap_sslverify));$page_id='';
```

### ⚫ SSRF — `admin/authorization.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -256 +256 @@
+                // FIX: wp_http_validate_url( $contentget ) + host allowlist before the request
                 $contentget=wp_remote_get($url,array('sslverify'=> $smap_sslverify));$page_id='';
```

### ⚫ SSRF — `admin/authorization.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_remote, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/authorization.php
+++ b/admin/authorization.php
@@ -334 +334 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_post( $url, array('method' => 'POST',
```

### ⚫ XSS — `admin/settings.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -52 +52 @@
+// FIX: esc_html( $_GET['ln_auth_err'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo esc_html($_GET['ln_auth_err']);?>
```

### ⚫ XSS — `admin/settings.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -69 +69 @@
+// FIX: esc_html( $_GET['th_auth_err'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo esc_html($_GET['th_auth_err']);?>
```

### ⚫ XSS — `admin/settings.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -86 +86 @@
+// FIX: esc_html( $_GET['tw_auth_err'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo esc_html($_GET['tw_auth_err']);?>
```

### ⚫ XSS — `admin/settings.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -103 +103 @@
+// FIX: esc_html( $_GET['tb_auth_err'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo esc_html($_GET['tb_auth_err']);?>
```

---

```
======================================
Round Summary

Target:          social-media-auto-publish
Version:         3.6.10
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 14
Root Cause:      echo $content;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
