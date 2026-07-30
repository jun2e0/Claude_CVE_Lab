# Vulnerability Scan Report — `download-manager` v3.3.67

- Generated: 2026-07-30 11:57:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1a1007d5e2e57d036f2f762f5b00be02646af47126a3246c05689dfcc2df376a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 17 |
| 🟣 authz_review | 12 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 32 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `src/Admin/Menu/Packages.php:213` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Packages.php
+++ b/src/Admin/Menu/Packages.php
@@ -213 +213 @@
+			// FIX: use an allowlist; validate_file($in) and restrict to a known base dir
 			$in = @fopen( $_FILES['package_file']['tmp_name'], "rb" );
```

### 🟠 PATH_TRAVERSAL — `src/Admin/Menu/Packages.php:226` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Packages.php
+++ b/src/Admin/Menu/Packages.php
@@ -226 +226 @@
+			// FIX: sanitize_file_name( basename( $_FILES['package_file'] ) ) + base-dir containment check
 			@unlink( $_FILES['package_file']['tmp_name'] );
```

### 🟠 FILE_DELETE — `src/Admin/Menu/Packages.php:226` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Packages.php
+++ b/src/Admin/Menu/Packages.php
@@ -226 +226 @@
+			// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 			@unlink( $_FILES['package_file']['tmp_name'] );
```

### 🟠 XSS — `src/User/Login.php:237` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/src/User/Login.php
+++ b/src/User/Login.php
@@ -237 +237 @@
+            // FIX: esc_html( $user_data )   /* or esc_attr / wp_kses_post depending on context */
             if (!is_object($user_data) || !isset($user_data->user_login)) die('error');
```

### 🟠 XSS — `src/__/Apply.php:495` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/src/__/Apply.php
+++ b/src/__/Apply.php
@@ -495 +495 @@
+        // FIX: esc_html( $_REQUEST['id'] )   /* or esc_attr / wp_kses_post depending on context */
         if (!isset($_REQUEST['id'])) die('ID Missing!');
```

### 🟠 HEADER_INJECTION — `src/__/Session.php:105` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/src/__/Session.php
+++ b/src/__/Session.php
@@ -105 +105 @@
+        // FIX: strip CR/LF and sanitize before header( $deviceID )
         @\setcookie('__wpdm_client', $deviceID, 0, "/", $domain, $secure, true);
```

### 🟡 DESERIALIZE — `src/Admin/Menu/Categories.php:334` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Categories.php
+++ b/src/Admin/Menu/Categories.php
@@ -334 +334 @@
+// FIX: json_decode($currentAccess) OR unserialize($currentAccess, ['allowed_classes' => false])
 $currentAccess = maybe_unserialize(get_term_meta($tag_ID, '__wpdm_access', true));
```

### 🟡 DESERIALIZE — `src/__/Apply.php:304` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/__/Apply.php
+++ b/src/__/Apply.php
@@ -304 +304 @@
+// FIX: json_decode($matched) OR unserialize($matched, ['allowed_classes' => false])
 $matched = (is_array(@maybe_unserialize($package['access'])) && is_user_logged_in()) ? array_intersect($current_user->roles, @maybe_unserialize($package['access'])) : array();
```

### 🟡 XSS — `src/__/FileSystem.php:268` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/__/FileSystem.php
+++ b/src/__/FileSystem.php
@@ -268 +268 @@
+// FIX: esc_html( $fp )   /* or esc_attr / wp_kses_post depending on context */
 echo fread( $fp, $buffer );
```

### 🟢 PRIVILEGE_ESCALATION — `src/User/EditProfile.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_user_role`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PRIVILEGE_ESCALATION candidate via dataflow [multi-hop]: taint reaches wp_insert_user_role

**Suggested fix (diff):**

```diff
--- a/src/User/EditProfile.php
+++ b/src/User/EditProfile.php
@@ -70 +70 @@
+// FIX: never take the role/capability from the request: allowlist it (and reject 'administrator'), then current_user_can('promote_users')
 wp_update_user($pfile_data);
```

### 🟢 AUTH_BYPASS — `src/User/Login.php:192` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_signon`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_signon

**Suggested fix (diff):**

```diff
--- a/src/User/Login.php
+++ b/src/User/Login.php
@@ -192 +192 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 $user = wp_signon($creds, false);
```

### 🟢 AUTH_BYPASS — `src/User/Login.php:202` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_set_auth_cookie`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_auth_cookie

**Suggested fix (diff):**

```diff
--- a/src/User/Login.php
+++ b/src/User/Login.php
@@ -202 +202 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 wp_set_auth_cookie($user->ID);
```

### 🟢 LFI — `src/__/FileSystem.php:997` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/src/__/FileSystem.php
+++ b/src/__/FileSystem.php
@@ -997 +997 @@
+// FIX: use an allowlist; validate_file($mimeType) and restrict to a known base dir
 $mimeType = $finfo->file( $file );
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:36` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -36 +36 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:127` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -127 +127 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 OPTIONS_WRITE — `src/Admin/Menu/Settings.php:145` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -145 +145 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             if (!isset($_POST['__wpdm_skip_locks'])) delete_option('__wpdm_skip_locks');
```

### 🔵 OPTIONS_WRITE — `src/Admin/Menu/Settings.php:146` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -146 +146 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             if (!isset($_POST['__wpdm_login_form'])) delete_option('__wpdm_login_form');
```

### 🔵 OPTIONS_WRITE — `src/Admin/Menu/Settings.php:147` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -147 +147 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             if (!isset($_POST['__wpdm_cat_desc'])) delete_option('__wpdm_cat_desc');
```

### 🔵 OPTIONS_WRITE — `src/Admin/Menu/Settings.php:148` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -148 +148 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             if (!isset($_POST['__wpdm_cat_img'])) delete_option('__wpdm_cat_img');
```

### 🔵 OPTIONS_WRITE — `src/Admin/Menu/Settings.php:149` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -149 +149 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             if (!isset($_POST['__wpdm_cat_tb'])) delete_option('__wpdm_cat_tb');
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:170` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -170 +170 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:190` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -190 +190 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:249` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -249 +249 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:264` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -264 +264 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 XSS — `src/Admin/Menu/Settings.php:279` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Settings.php
+++ b/src/Admin/Menu/Settings.php
@@ -279 +279 @@
+            // FIX: esc_html( $_POST['__wpdms_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
             if(!wp_verify_nonce($_POST['__wpdms_nonce'], WPDMSET_NONCE_KEY)) die(__('Security token is expired! Refresh the page and try again.', 'download-manager'));
```

### 🔵 OPTIONS_WRITE — `src/Admin/views/welcome.php:21` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Admin/views/welcome.php
+++ b/src/Admin/views/welcome.php
@@ -21 +21 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('__wpdm_purl_base', sanitize_text_field($_POST['wpdm_purl_base']));
```

### 🔵 OPTIONS_WRITE — `src/Admin/views/welcome.php:24` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Admin/views/welcome.php
+++ b/src/Admin/views/welcome.php
@@ -24 +24 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('__wpdm_curl_base', sanitize_text_field($_POST['wpdm_curl_base']));
```

### 🔵 OPTIONS_WRITE — `src/Admin/views/welcome.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/src/Admin/views/welcome.php
+++ b/src/Admin/views/welcome.php
@@ -39 +39 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('__wpdm_user_type', sanitize_text_field($_POST['wpdm_user_type']));
```

### 🔵 PATH_TRAVERSAL — `src/AssetManager/AssetManager.php:526` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/AssetManager/AssetManager.php
+++ b/src/AssetManager/AssetManager.php
@@ -526 +526 @@
+            // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
             file_put_contents($path, $content);
```

### 🔵 HEADER_INJECTION — `src/User/EditProfile.php:109` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/User/EditProfile.php
+++ b/src/User/EditProfile.php
@@ -109 +109 @@
+            // FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_REFERER'] )
             header("location: " . $_SERVER['HTTP_REFERER']);
```

### ⚪ DESERIALIZE — `src/Admin/views/templates/list-templates.php:46` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/views/templates/list-templates.php
+++ b/src/Admin/views/templates/list-templates.php
@@ -46 +46 @@
+        // FIX: json_decode($tplstatus) OR unserialize($tplstatus, ['allowed_classes' => false])
         $tplstatus = maybe_unserialize(get_option("_fm_{$ttype}_template_status"));
```

### ⚪ XSS — `src/Admin/views/templates/list-templates.php:68` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/views/templates/list-templates.php
+++ b/src/Admin/views/templates/list-templates.php
@@ -68 +68 @@
+            // FIX: esc_html( $ttype )   /* or esc_attr / wp_kses_post depending on context */
             <tr valign="top" class="author-self status-inherit" id="template-<?php echo $ttype; ?>-<?php echo $ctpl; ?>">
```

### ⚪ XSS — `src/Admin/views/templates/list-templates.php:84` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Admin/views/templates/list-templates.php
+++ b/src/Admin/views/templates/list-templates.php
@@ -84 +84 @@
+                    // FIX: esc_html( $ttype )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="#" data-href="admin-ajax.php?action=template_preview&_type=<?php echo $ttype; ?>&template=<?php echo $ctpl; ?>&_tplnonce=<?php echo  wp_create_nonce(WPDM_PUB_NONCE) ?>" rel="<?php echo $ctpl; ?>" class="template_preview btn btn-sm btn-success"><i class="fa fa-desktop"></i> Preview</a>
```

### ⚪ XSS — `src/Package/views/lock-options-iframe.php:840` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Package/views/lock-options-iframe.php
+++ b/src/Package/views/lock-options-iframe.php
@@ -840 +840 @@
+                // FIX: esc_html( $extras )   /* or esc_attr / wp_kses_post depending on context */
                 echo WPDM()->package->downloadLink(wpdm_query_var('__wpdmlo', 'int'), 1, $extras);
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/AdminController.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_remove_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax removeNotices() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/AdminController.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hide_wpdmpro_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hideProNotice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/MediaLibrary/MediaAccessControl.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdm_media_pass`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler makeMediaPass() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Package/PackageController.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_view_count`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax addViewCount() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/User/PublicProfile.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdm_get_profile_menu_content`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler menuContent() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/User/UserController.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdmdz_update_user_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax updateUserStatus() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/__/Apply.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:showLockOptions`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler showLockOptions() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/__/Apply.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdm_verify_file_pass`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler checkFilePassword() reads/renders post content or meta, writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/__/Apply.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_verify_file_pass`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax checkFilePassword() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Menu/Templates.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_save_email_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax saveEmailTemplate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Menu/Templates.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_template_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax updateTemplateStatus() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Admin/Menu/Templates.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdm_save_email_setting`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax saveEmailSetting() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/User/Login.php:447` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/User/Login.php
+++ b/src/User/Login.php
@@ -447 +447 @@
+                        // FIX: wp_safe_redirect( wp_validate_redirect( $_GET, home_url() ) )
                         wp_redirect(add_query_arg($_GET, $this->url()));
```

### ⚫ FILE_UPLOAD — `src/Admin/Menu/Packages.php:189` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Menu/Packages.php
+++ b/src/Admin/Menu/Packages.php
@@ -189 +189 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$moved = move_uploaded_file( $_FILES['package_file']['tmp_name'], UPLOAD_DIR . $filename );
```

### ⚫ XSS — `src/MediaLibrary/views/media-tab.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/MediaLibrary/views/media-tab.php
+++ b/src/MediaLibrary/views/media-tab.php
@@ -27 +27 @@
+            // FIX: esc_html( $_GET['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="post_mime_type" value="<?php echo isset( $_GET['post_mime_type'] ) ? esc_attr( $_GET['post_mime_type'] ) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          download-manager
Version:         3.3.67
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      46  FalsePositives(x-verified): 3
Root Cause:      $in = @fopen( $_FILES['package_file']['tmp_name'], "rb" );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
