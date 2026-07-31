# Vulnerability Scan Report — `better-wp-security` v10.0.3

- Generated: 2026-07-31 11:38:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `df019f8861f77bdc7b08939b9b4b6afb2b000d1a577ccacd8660c5fc2144f493`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 4 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 13 |

> Knowledge base has 20 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `core/admin-pages/init.php:248` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/core/admin-pages/init.php
+++ b/core/admin-pages/init.php
@@ -248 +248 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 require_once( $file );
```

### 🟠 XSS — `core/modules/security-check-pro/utility.php:83` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/modules/security-check-pro/utility.php
+++ b/core/modules/security-check-pro/utility.php
@@ -83 +83 @@
+		// FIX: esc_html( $_POST['expect'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<response>{$_POST['expect']}:" . ( empty( $ip_header['name'] ) ? 'false' : 'true' ) . ':' . ( $ssl_supported ? 'true' : 'false' ) . '</response>';
```

### 🟠 RCE — `core/modules/two-factor/class-itsec-two-factor-interstitial.php:129` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/modules/two-factor/class-itsec-two-factor-interstitial.php
+++ b/core/modules/two-factor/class-itsec-two-factor-interstitial.php
@@ -129 +129 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $provider ) + allowlist
 			$provider = call_user_func( array( $provider, 'get_instance' ) );
```

### 🟡 XSS — `core/admin-pages/page-logs.php:328` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/admin-pages/page-logs.php
+++ b/core/admin-pages/page-logs.php
@@ -328 +328 @@
+// FIX: esc_html( $message['message'] )   /* or esc_attr / wp_kses_post depending on context */
 <p><?php echo $message['message']; ?></p>
```

### 🟡 XSS — `core/admin-pages/page-logs.php:336` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/admin-pages/page-logs.php
+++ b/core/admin-pages/page-logs.php
@@ -336 +336 @@
+// FIX: esc_html( $row['header'] )   /* or esc_attr / wp_kses_post depending on context */
 <th scope="row"><?php echo $row['header']; ?></th>
```

### 🟡 XSS — `core/lib/class-itsec-wp-list-table.php:567` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-wp-list-table.php
+++ b/core/lib/class-itsec-wp-list-table.php
@@ -567 +567 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( "<option %s value='%s'>%s</option>\n",
```

### 🟡 XSS — `core/lib/form.php:147` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/lib/form.php
+++ b/core/lib/form.php
@@ -147 +147 @@
+// FIX: esc_html( $var )   /* or esc_attr / wp_kses_post depending on context */
 echo " $var=\"$val\"";
```

### 🟢 DESERIALIZE — `core/lib/debug.php:27` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/core/lib/debug.php
+++ b/core/lib/debug.php
@@ -27 +27 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize( serialize( $data ) );
```

### 🟢 DESERIALIZE — `core/modules/file-change/lib/package-theme.php:122` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $serialized)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/core/modules/file-change/lib/package-theme.php
+++ b/core/modules/file-change/lib/package-theme.php
@@ -122 +122 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize( $serialized );
```

### 🟢 OPEN_REDIRECT — `core/modules/hide-backend/class-itsec-hide-backend.php:269` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/core/modules/hide-backend/class-itsec-hide-backend.php
+++ b/core/modules/hide-backend/class-itsec-hide-backend.php
@@ -269 +269 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect( $url );
```

### ⚪ AUTH_BYPASS — `core/lib/class-itsec-lib-login-interstitial.php:420` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -420 +420 @@
+			// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 			wp_set_current_user( $session->get_user()->ID );
```

### ⚪ AUTH_BYPASS — `core/lib/class-itsec-lib-login-interstitial.php:931` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_set_auth_cookie`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -931 +931 @@
+		// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 		wp_set_auth_cookie( $user->ID, $session->is_remember_me(), $secure );
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/admin-pages/init.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:itsec-set-user-setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_user_setting() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `vendor-prod/patchstack/firewall/src/Request.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/vendor-prod/patchstack/firewall/src/Request.php
+++ b/vendor-prod/patchstack/firewall/src/Request.php
@@ -92 +92 @@
+                // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
                 $data = @file_get_contents( 'php://input' );
```

### ⚫ XSS — `core/admin-pages/page-debug.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin-pages/page-debug.php
+++ b/core/admin-pages/page-debug.php
@@ -191 +191 @@
+							// FIX: esc_html( $module )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo esc_attr( $module ); ?>"><?php echo esc_html( $module ); ?></option>
```

### ⚫ XSS — `core/lib/class-itsec-lib-login-interstitial.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -374 +374 @@
+			// FIX: esc_html( $_REQUEST[ self::SHOW_AFTER_LOGIN ] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="' . esc_attr( self::SHOW_AFTER_LOGIN ) . '" value="' . esc_attr( $_REQUEST[ self::SHOW_AFTER_LOGIN ] ) . '">';
```

### ⚫ XSS — `core/lib/class-itsec-lib-login-interstitial.php:674` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -674 +674 @@
+		// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="itsec-<?php echo esc_attr( $action ); ?>" id="itsec-<?php echo esc_attr( $action ); ?>"
```

### ⚫ XSS — `core/lib/class-itsec-lib-login-interstitial.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -679 +679 @@
+			// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="action" value="<?php echo esc_attr( "itsec-{$action}" ); ?>">
```

### ⚫ XSS — `core/lib/class-itsec-lib-login-interstitial.php:682` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -682 +682 @@
+			// FIX: esc_html( $session )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="<?php echo esc_attr( self::R_TOKEN ) ?>" value="<?php echo esc_attr( $session->get_signature() ); ?>">
```

### ⚫ XSS — `core/lib/class-itsec-lib-login-interstitial.php:683` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-lib-login-interstitial.php
+++ b/core/lib/class-itsec-lib-login-interstitial.php
@@ -683 +683 @@
+			// FIX: esc_html( $session )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="<?php echo esc_attr( self::R_SESSION ) ?>" value="<?php echo esc_attr( $session->get_id() ); ?>">
```

### ⚫ XSS — `core/lib/class-itsec-wp-list-table.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-wp-list-table.php
+++ b/core/lib/class-itsec-wp-list-table.php
@@ -330 +330 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `core/lib/class-itsec-wp-list-table.php:332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-wp-list-table.php
+++ b/core/lib/class-itsec-wp-list-table.php
@@ -332 +332 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `core/lib/class-itsec-wp-list-table.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-wp-list-table.php
+++ b/core/lib/class-itsec-wp-list-table.php
@@ -334 +334 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `core/lib/class-itsec-wp-list-table.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/lib/class-itsec-wp-list-table.php
+++ b/core/lib/class-itsec-wp-list-table.php
@@ -336 +336 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ XSS — `core/modules/two-factor/class-itsec-two-factor.php:193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/modules/two-factor/class-itsec-two-factor.php
+++ b/core/modules/two-factor/class-itsec-two-factor.php
@@ -193 +193 @@
+							   // FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 							   value="<?php echo esc_attr( $class ); ?>" <?php checked( in_array( $class, $enabled_providers ) ); ?> />
```

### ⚫ XSS — `core/modules/two-factor/class-itsec-two-factor.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/modules/two-factor/class-itsec-two-factor.php
+++ b/core/modules/two-factor/class-itsec-two-factor.php
@@ -205 +205 @@
+							   // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 							   id="<?php echo esc_attr( $this->_provider_user_meta_key . '-' . $class ); ?>" <?php checked( $class, $primary_provider ); ?> />
```

---

```
======================================
Round Summary

Target:          better-wp-security
Version:         10.0.3
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 13
Root Cause:      require_once( $file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
