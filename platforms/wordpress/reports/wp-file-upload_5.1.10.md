# Vulnerability Scan Report — `wp-file-upload` v5.1.10

- Generated: 2026-08-11 04:04:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8e3d4a888b51d93d578130ed4d0718342847776d9f921df75225816f7064f888`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 9 |
| 🟣 authz_review | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 12 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/wfu_ajaxactions.php:186` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -186 +186 @@
+	// FIX: esc_html( $_REQUEST['session_token'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_REQUEST['session_token']) || !isset($_REQUEST['sid']) || !isset($_REQUEST['unique_id']) ) die();
```

### 🟠 XSS — `lib/wfu_ajaxactions.php:331` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -331 +331 @@
+	// FIX: esc_html( $_REQUEST['session_token'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_REQUEST['session_token']) || !isset($_REQUEST['sid']) || !isset($_REQUEST['unique_id']) || !isset($_REQUEST['index']) || !isset($_REQUEST['mode']) ) die();
```

### 🟠 XSS — `lib/wfu_ajaxactions.php:644` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -644 +644 @@
+	// FIX: esc_html( $_POST['shortcode'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_POST['shortcode']) || !isset($_POST['shortcode_original']) || !isset($_POST['post_id']) || !isset($_POST['post_hash']) || !isset($_POST['shortcode_position']) || !isset($_POST['shortcode_tag']) || !isset($_POST['widget_id']) || !isset($_POST['nonce']) ) die();
```

### 🟠 XSS — `lib/wfu_ajaxactions.php:915` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -915 +915 @@
+	// FIX: esc_html( $_POST['folder1'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_POST['folder1']) || !isset($_POST['folder2']) || !isset($_POST['nonce']) ) die();
```

### 🟠 XSS — `lib/wfu_ajaxactions.php:1253` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -1253 +1253 @@
+	// FIX: esc_html( $_POST['token'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_POST['token']) || !isset($_POST['page']) ) die();
```

### 🟠 XSS — `lib/wfu_ajaxactions.php:1285` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -1285 +1285 @@
+	// FIX: esc_html( $_POST['token'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_POST['token']) || !isset($_POST['page']) ) die();
```

### 🟠 XSS — `lib/wfu_ajaxactions.php:1317` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -1317 +1317 @@
+	// FIX: esc_html( $_POST['code'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_POST['code']) || !isset($_POST['token']) || !isset($_POST['page']) ) die();
```

### 🟡 XSS — `lib/wfu_admin.php:742` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_admin.php
+++ b/lib/wfu_admin.php
@@ -742 +742 @@
+// FIX: esc_html( $echo_str )   /* or esc_attr / wp_kses_post depending on context */
 echo $echo_str;
```

### 🟡 LFI — `wfu_file_downloader.php:32` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wfu_file_downloader.php
+++ b/wfu_file_downloader.php
@@ -32 +32 @@
+// FIX: use an allowlist; validate_file($dataenc) and restrict to a known base dir
 $dataenc = @file_get_contents($filepath);
```

### 🟢 LFI — `lib/wfu_functions.php:3861` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $action)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/lib/wfu_functions.php
+++ b/lib/wfu_functions.php
@@ -3861 +3861 @@
+// FIX: use an allowlist; validate_file($action) and restrict to a known base dir
 if ( $action == 'upload' || $action == 'include' || $action == 'datasubmit' ) {
```

### 🟢 OPTIONS_WRITE — `lib/wfu_functions.php:5376` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/lib/wfu_functions.php
+++ b/lib/wfu_functions.php
@@ -5376 +5376 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option($option, $value, $autoload);
```

### 🔵 XSS — `lib/wfu_ajaxactions.php:343` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -343 +343 @@
+	// FIX: esc_html( $session_token )   /* or esc_attr / wp_kses_post depending on context */
 	if ( $session_token == "" || $mode == "" ) die();
```

### 🔵 AUTH_BYPASS — `lib/wfu_ajaxactions.php:343` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches loose_secret_compare, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -343 +343 @@
+	// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 	if ( $session_token == "" || $mode == "" ) die();
```

### 🔵 XSS — `lib/wfu_ajaxactions.php:408` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -408 +408 @@
+	// FIX: esc_html( $_REQUEST['session_token'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_REQUEST['session_token']) ) die();
```

### 🔵 XSS — `lib/wfu_ajaxactions.php:416` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -416 +416 @@
+	// FIX: esc_html( $_REQUEST['params_index'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_REQUEST['params_index']) ) die();
```

### 🔵 XSS — `lib/wfu_ajaxactions.php:567` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -567 +567 @@
+	// FIX: esc_html( $_POST["subdir_sel_index"] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_POST["subdir_sel_index"]) ) die();
```

### 🔵 XSS — `lib/wfu_ajaxactions.php:577` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -577 +577 @@
+		// FIX: esc_html( $_POST['consent_result'] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( !isset($_POST['consent_result']) ) die();
```

### 🔵 XSS — `lib/wfu_ajaxactions.php:726` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -726 +726 @@
+	// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_POST['post_id']) || !isset($_POST['post_hash']) ) die();
```

### 🔵 XSS — `lib/wfu_ajaxactions.php:727` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -727 +727 @@
+	// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( $_POST['post_id'] == "" ) die();
```

### 🔵 XSS — `lib/wfu_ajaxactions.php:768` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -768 +768 @@
+	// FIX: esc_html( $_POST['upload_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_POST['upload_id']) || !isset($_POST['post_id']) || !isset($_POST['post_hash']) || !isset($_POST['shortcode_tag']) || !isset($_POST['widget_id']) ) die();
```

### 🔵 XSS — `lib/wfu_ajaxactions.php:864` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -864 +864 @@
+	// FIX: esc_html( $_POST['shortcode'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( !isset($_POST['shortcode']) || !isset($_POST['post_id']) || !isset($_POST['shortcode_tag']) || !isset($_POST['nonce']) ) die();
```

### 🔵 XSS — `lib/wfu_ajaxactions.php:927` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -927 +927 @@
+	// FIX: esc_html( $folder1 )   /* or esc_attr / wp_kses_post depending on context */
 	if ( wfu_plugin_encode_string($folder1) != $_POST['folder1'] || wfu_plugin_encode_string($folder2) != $_POST['folder2'] ) die();
```

### 🔵 XSS — `wfu_loader.php:887` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wfu_loader.php
+++ b/wfu_loader.php
@@ -887 +887 @@
+				// FIX: esc_html( $_POST['consentresult_'.$sid] )   /* or esc_attr / wp_kses_post depending on context */
 				if ( !isset($_POST['consentresult_'.$sid]) ) die();
```

### 🟣 BROKEN_ACCESS_CONTROL — `wfu_loader.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wfu_ajax_action`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wfu_ajax_action_callback() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wfu-uploader-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wfu_loader.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wfu_ajax_action_cancel_upload`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wfu_ajax_action_cancel_upload() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wfu-uploader-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wfu_loader.php:84` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wfu_ajax_action_download_file_monitor`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler wfu_ajax_action_download_file_monitor() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wfu_download_file_invoker'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `lib/wfu_admin_maintenance.php:447` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $affected_recs reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `lib/wfu_admin_maintenance.php:466` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $recs_count reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `lib/wfu_admin_maintenance.php:467` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $recs_count reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `lib/wfu_admin_maintenance.php:468` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $recs_count reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `lib/wfu_functions.php:3869` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $oldrecs reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `lib/wfu_functions.php:3898` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $existing reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `lib/wfu_admin_uploadedfiles.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $last_idlog reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `lib/wfu_ajaxactions.php:343` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from REST-PARAM in wfu_ajax_action_cancel_upload - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `lib/wfu_ajaxactions.php:1184` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from SLASHED-REQUEST in wfu_ajax_action_download_file_monitor - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `lib/wfu_admin_maintenance.php:447` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_admin_maintenance.php
+++ b/lib/wfu_admin_maintenance.php
@@ -447 +447 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $affected_recs )   /* never interpolate raw */
 $affected_recs = $wpdb->get_results("SELECT * FROM $table_name1".wfu_clean_log_where_query($data));
```

### ⚫ SQLI — `lib/wfu_admin_maintenance.php:466` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_admin_maintenance.php
+++ b/lib/wfu_admin_maintenance.php
@@ -466 +466 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $recs_count )   /* never interpolate raw */
 $recs_count = $wpdb->query($query1);
```

### ⚫ XSS — `lib/wfu_ajaxactions.php:430` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -430 +430 @@
+		// FIX: esc_html( $echo_str )   /* or esc_attr / wp_kses_post depending on context */
 		$echo_str .= esc_html(print_r(wfu_sanitize($_REQUEST), true));
```

### ⚫ XSS — `lib/wfu_ajaxactions.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -452 +452 @@
+			// FIX: esc_html( $echo_str )   /* or esc_attr / wp_kses_post depending on context */
 			$echo_str .= esc_html(print_r(wfu_sanitize($_REQUEST), true));
```

### ⚫ XSS — `lib/wfu_ajaxactions.php:1055` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lib/wfu_ajaxactions.php
+++ b/lib/wfu_ajaxactions.php
@@ -1055 +1055 @@
+			// FIX: esc_html( $_POST['browser'] )   /* or esc_attr / wp_kses_post depending on context */
 			die(esc_html(apply_filters('_wfu_ajax_action_download_file_invoker', 'wfu_ajax_action_download_file_invoker:not_allowed:'.( isset($_POST['browser']) ? WFU_BROWSER_DOWNLOADFILE_NOTALLOWED : 'You are not allowed to download this file!' ))));
```

---

```
======================================
Round Summary

Target:          wp-file-upload
Version:         5.1.10
Finding:         xss via die/exit
Status:          likely_true_positive
Candidates:      35  FalsePositives(x-verified): 5
Root Cause:      if ( !isset($_REQUEST['session_token']) || !isset($_REQUEST['sid']) || !isset($_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
