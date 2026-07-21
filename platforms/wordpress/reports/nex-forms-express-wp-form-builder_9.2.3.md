# Vulnerability Scan Report — `nex-forms-express-wp-form-builder` v9.2.3

- Generated: 2026-07-20 16:28:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b369b8322aecccfee28b11658a1257cb693f35b77eb39eea474fa471955c0ef3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 11 |
| 🔵 inconclusive_authgated | 7 |
| 🟣 authz_review | 12 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 18 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `includes/classes/class.dashboard.php:2159` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -2159 +2159 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("RENAME TABLE `".$get_existing_table."` TO `".$table_name."`"); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### 🟡 SQLI — `includes/classes/class.dashboard.php:3121` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -3121 +3121 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $form_entries )   /* never interpolate raw */
 $form_entries = $wpdb->get_results('SELECT * FROM '.$wpdb->prefix.'wap_nex_forms_entries WHERE '.$where_str); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### 🟡 SQLI — `includes/classes/class.dashboard.php:4290` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -4290 +4290 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $table_fields )   /* never interpolate raw */
 $table_fields = $wpdb->get_results('SHOW FIELDS FROM '.$wpdb->prefix.$table); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### 🟡 SQLI — `includes/classes/class.dashboard.php:4386` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -4386 +4386 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 $records = $wpdb->get_results($get_records); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### 🟡 XSS — `includes/classes/class.dashboard.php:5735` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -5735 +5735 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 SQLI — `includes/classes/class.db.php:255` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -255 +255 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $fields )   /* never interpolate raw */
 $fields 	= $wpdb->get_results('SHOW FIELDS FROM ' . $wpdb->prefix .sanitize_text_field($db_table)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### 🟡 SQLI — `includes/classes/class.db.php:324` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -324 +324 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $fields )   /* never interpolate raw */
 $fields 	= $wpdb->get_results('SHOW FIELDS FROM `'. $wpdb->prefix . sanitize_text_field($db_table).'`'); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### 🟡 SQLI — `includes/classes/class.db.php:366` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -366 +366 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $fields )   /* never interpolate raw */
 $fields 	= $wpdb->get_results('SHOW FIELDS FROM `' . $wpdb->prefix . sanitize_text_field($db_table).'`'); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### 🟡 SQLI — `includes/classes/class.db.php:918` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -918 +918 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $fields )   /* never interpolate raw */
 $fields 	= $wpdb->get_results("SHOW FIELDS FROM " . $wpdb->prefix . sanitize_text_field($db_table)); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### 🟡 XSS — `main.php:2623` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -2623 +2623 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟡 XSS — `main.php:3865` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -3865 +3865 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🔵 XSS — `includes/classes/class.db.php:2860` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -2860 +2860 @@
+			// FIX: esc_html( $_POST['echo'] )   /* or esc_attr / wp_kses_post depending on context */
 			if($_POST['echo'])
```

### 🔵 XSS — `includes/classes/class.db.php:3045` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches print, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -3045 +3045 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		if(!array_key_exists('enable-print-scripts',$_POST))
```

### 🔵 XSS — `includes/classes/class.db.php:3046` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches print, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -3046 +3046 @@
+			// FIX: esc_html( $_POST['enable-print-scripts'] )   /* or esc_attr / wp_kses_post depending on context */
 			$_POST['enable-print-scripts'] = '2';
```

### 🔵 XSS — `includes/classes/class.db.php:3130` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches print, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -3130 +3130 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		if(!array_key_exists('enable-print-styles',$_POST))
```

### 🔵 XSS — `includes/classes/class.db.php:3131` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches print, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -3131 +3131 @@
+			// FIX: esc_html( $_POST['enable-print-styles'] )   /* or esc_attr / wp_kses_post depending on context */
 			$_POST['enable-print-styles'] = '0';
```

### 🔵 LFI — `includes/classes/class.db.php:3302` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -3302 +3302 @@
+				// FIX: use an allowlist; validate_file($import_form) and restrict to a known base dir
 				$import_form = file_get_contents($_FILES['form_html']['tmp_name']);
```

### 🔵 FILE_UPLOAD — `includes/classes/class.functions.php:1049` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.functions.php
+++ b/includes/classes/class.functions.php
@@ -1049 +1049 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$movefile = wp_handle_upload( $uploadedfile, $upload_overrides );
```

### ⚪ FILE_UPLOAD — `main.php:2806` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -2806 +2806 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$movefile = wp_handle_upload($uploadedfile, $upload_overrides);
```

### ⚪ FILE_UPLOAD — `main.php:2842` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -2842 +2842 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$movefile = wp_handle_upload($uploadedfile, $upload_overrides);
```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:2688` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:submit_nex_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler submit_nex_form() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:2691` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:nf_resend_email`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler nf_send_mail() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:2694` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:nf_send_nf_email`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler nf_send_mail() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:2697` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:nf_add_form_view`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler NEXForms_add_view() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:2718` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:nf_add_form_interaction`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler NEXForms_add_form_interaction() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:2687` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:submit_nex_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax submit_nex_form() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:2690` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nf_resend_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nf_send_mail() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:2693` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nf_send_nf_email`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax nf_send_mail() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:2696` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nf_add_form_view`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax NEXForms_add_view() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `main.php:2717` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nf_add_form_interaction`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax NEXForms_add_form_interaction() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class.db.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:get_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax NEXForms_get_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class.functions.php:2017` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_nf_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_nf_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/classes/class.db.php:3231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -3231 +3231 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url );
```

### ⚫ SSRF — `includes/classes/class.db.php:843` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -843 +843 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( 'https://basixonline.net/activate-license-new-api-v3', array(
```

### ⚫ SQLI — `main.php:3606` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [second-order stored->read]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -3606 +3606 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $form_data )   /* never interpolate raw */
 $form_data = $wpdb->get_results($sql);
```

### ⚫ XSS — `includes/classes/class.dashboard.php:5314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches print_r, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -5314 +5314 @@
+			// FIX: esc_html( $field_selection )   /* or esc_attr / wp_kses_post depending on context */
 			print_r($field_selection);
```

### ⚫ XSS — `includes/classes/class.dashboard.php:5571` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches print_r, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -5571 +5571 @@
+				// FIX: esc_html( $field_selection )   /* or esc_attr / wp_kses_post depending on context */
 				print_r($field_selection);
```

### ⚫ XSS — `main.php:1761` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -1761 +1761 @@
+			// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 			print_r($_REQUEST);
```

### ⚫ SQLI — `includes/classes/class.dashboard.php:2219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -2219 +2219 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 			$records = $wpdb->get_results($wpdb->prepare('SELECT * FROM `'.$wpdb->prefix.'wap_nex_forms_entries` WHERE `nex_forms_Id`=%d ORDER BY `last_update` DESC LIMIT 500 OFFSET 0', sanitize_text_field($_POST['report_form']))); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### ⚫ SQLI — `includes/classes/class.dashboard.php:4978` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -4978 +4978 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 			$records = $wpdb->get_results($wpdb->prepare('SELECT * FROM '.$wpdb->prefix.'wap_nex_forms_entries WHERE nex_forms_Id=%d', sanitize_text_field($_POST['form_Id']))); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### ⚫ SQLI — `includes/classes/class.dashboard.php:5307` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -5307 +5307 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $db_table )   /* never interpolate raw */
 			$db_table = $wpdb->get_var($wpdb->prepare('SELECT db_table FROM '.$wpdb->prefix.'wap_nex_forms_reports WHERE Id=%d', sanitize_title($_POST['report_update_id']))); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### ⚫ SQLI — `includes/classes/class.dashboard.php:5332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -5332 +5332 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 			$records = $wpdb->get_results($wpdb->prepare('SELECT * FROM `'.$wpdb->prefix.'wap_nex_forms_entries` WHERE `nex_forms_Id`=%d ORDER BY `last_update` DESC LIMIT 500 OFFSET 0', sanitize_text_field($_POST['form_Id']))); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### ⚫ SQLI — `includes/classes/class.dashboard.php:5335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -5335 +5335 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $count_records )   /* never interpolate raw */
 			$count_records = $wpdb->get_var($wpdb->prepare('SELECT count(*) FROM '.$wpdb->prefix.'wap_nex_forms_entries WHERE nex_forms_Id=%d', sanitize_text_field($_POST['form_Id']))); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### ⚫ SQLI — `includes/classes/class.dashboard.php:5433` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.dashboard.php
+++ b/includes/classes/class.dashboard.php
@@ -5433 +5433 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $records )   /* never interpolate raw */
 					$records = $wpdb->get_results($wpdb->prepare('SELECT * FROM '.$wpdb->prefix.'wap_nex_forms_entries WHERE nex_forms_Id=%d LIMIT 100 OFFSET '.($i*100).'', sanitize_text_field($_POST['form_Id']))); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

### ⚫ XSS — `includes/classes/class.db.php:2861` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -2861 +2861 @@
+				// FIX: esc_html( $echo )   /* or esc_attr / wp_kses_post depending on context */
 				$echo = sanitize_text_field($_POST['echo']);
```

### ⚫ XSS — `includes/classes/class.db.php:3073` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -3073 +3073 @@
+		// FIX: esc_html( $enable_print_scripts )   /* or esc_attr / wp_kses_post depending on context */
 		$enable_print_scripts = sanitize_text_field($_POST['enable-print-scripts']);
```

### ⚫ XSS — `includes/classes/class.db.php:3139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.db.php
+++ b/includes/classes/class.db.php
@@ -3139 +3139 @@
+		// FIX: esc_html( $enable_print_styles )   /* or esc_attr / wp_kses_post depending on context */
 		$enable_print_styles = sanitize_text_field($_POST['enable-print-styles']);
```

### ⚫ HEADER_INJECTION — `includes/classes/class.export.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.export.php
+++ b/includes/classes/class.export.php
@@ -43 +43 @@
+					// FIX: strip CR/LF and sanitize before header( $db_actions )
 					header("Content-Disposition: attachment; filename=\"".$db_actions->get_title2(sanitize_title($_REQUEST['nex_forms_Id']),'wap_nex_forms').".txt\";" );
```

### ⚫ SQLI — `includes/classes/class.export.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class.export.php
+++ b/includes/classes/class.export.php
@@ -61 +61 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $form_data )   /* never interpolate raw */
 					$form_data = $wpdb->get_row($wpdb->prepare('SELECT * FROM '.$wpdb->prefix.'wap_nex_forms WHERE Id = %d ',sanitize_title($_REQUEST['nex_forms_Id']))); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
```

### ⚫ SQLI — `main.php:618` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/main.php
+++ b/main.php
@@ -618 +618 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $form_attr )   /* never interpolate raw */
 	$form_attr 	= $wpdb->get_row($wpdb->prepare('SELECT * FROM '.$wpdb->prefix.'wap_nex_forms WHERE Id = %d',sanitize_text_field($_REQUEST['form_Id']))); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter
```

---

```
======================================
Round Summary

Target:          nex-forms-express-wp-form-builder
Version:         9.2.3
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      32  FalsePositives(x-verified): 18
Root Cause:      $wpdb->query("RENAME TABLE `".$get_existing_table."` TO `".$table_name."`"); // 
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
