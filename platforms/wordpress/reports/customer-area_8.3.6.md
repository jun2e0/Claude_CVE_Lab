# Vulnerability Scan Report — `customer-area` v8.3.6

- Generated: 2026-08-12 04:28:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `38a5baf45f583e8ee7c56956199b3ac721820a25d1384d5baba69904a485ff0c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 4 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/php/core-addons/admin-area/admin-area-addon.class.php:324` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/admin-area/admin-area-addon.class.php
+++ b/src/php/core-addons/admin-area/admin-area-addon.class.php
@@ -324 +324 @@
+				// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 				do_action( 'cuar/core/admin/print-admin-page?page=' . $page, $this, $_GET['page'] );
```

### 🟠 FILE_UPLOAD — `src/php/core-addons/private-file/private-file-default-handlers.class.php:517` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/private-file/private-file-default-handlers.class.php
+++ b/src/php/core-addons/private-file/private-file-default-handlers.class.php
@@ -517 +517 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $upload_result = wp_handle_upload($uploaded_file, array('test_form' => false));
```

### 🟠 XSS — `src/php/core-addons/private-page/private-page-admin-interface.class.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/private-page/private-page-admin-interface.class.php
+++ b/src/php/core-addons/private-page/private-page-admin-interface.class.php
@@ -84 +84 @@
+					// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="' . $term->slug . '" ' . $selected . '>' . $term->name .' (' . $term->count .')</option>';
```

### 🟠 LFI — `src/php/core-addons/status/status-addon.class.php:293` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/status/status-addon.class.php
+++ b/src/php/core-addons/status/status-addon.class.php
@@ -293 +293 @@
+            // FIX: use an allowlist; validate_file($as_json) and restrict to a known base dir
             $as_json = file_get_contents($_FILES['cuar-settings-file']['tmp_name']);
```

### 🟠 AUTH_BYPASS — `src/php/core-classes/object-meta/field/user-password-field.class.php:86` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_set_password`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_set_password with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_password

**Suggested fix (diff):**

```diff
--- a/src/php/core-classes/object-meta/field/user-password-field.class.php
+++ b/src/php/core-classes/object-meta/field/user-password-field.class.php
@@ -86 +86 @@
+			// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 			wp_set_password( $pwd, $object_id );
```

### 🟡 XSS — `src/php/core-addons/log/templates/logs-page.template.php:40` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/log/templates/logs-page.template.php
+++ b/src/php/core-addons/log/templates/logs-page.template.php
@@ -40 +40 @@
+// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf('<option value="%1$s" %3$s>%2$s</option>', $slug, $label, $selected);
```

### ⚪ HEADER_INJECTION — `src/php/core-addons/private-file/private-file-default-handlers.class.php:981` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/private-file/private-file-default-handlers.class.php
+++ b/src/php/core-addons/private-file/private-file-default-handlers.class.php
@@ -981 +981 @@
+            // FIX: strip CR/LF and sanitize before header( $filename )
             header('Content-Disposition: inline; filename="' . $filename . '"');
```

### ⚪ HEADER_INJECTION — `src/php/core-addons/private-file/private-file-default-handlers.class.php:985` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/private-file/private-file-default-handlers.class.php
+++ b/src/php/core-addons/private-file/private-file-default-handlers.class.php
@@ -985 +985 @@
+            // FIX: strip CR/LF and sanitize before header( $filename )
             header('Content-Disposition: attachment; filename="' . $filename . '"');
```

### ⚪ XSS — `src/php/core-addons/status/status-addon.class.php:327` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/status/status-addon.class.php
+++ b/src/php/core-addons/status/status-addon.class.php
@@ -327 +327 @@
+            // FIX: esc_html( $as_json )   /* or esc_attr / wp_kses_post depending on context */
             echo $as_json;
```

### 🔶 XSS — `src/php/core-addons/admin-area/templates/dashboard-part-blog.template.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/php/core-classes/Licensing/licensing-client.class.php:97` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=instance, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `src/php/core-classes/object-meta/field/user-password-field.class.php:80` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from SLASHED-REQUEST in persist - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `src/php/core-addons/addresses/addresses-addon.class.php:225` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_save_address_for_owner is [NO-GUARD | CRITICAL] with guard=wp_ajax_cuar_save_address_for_owner,wp_ajax_nopriv_cuar_save_address_for_owner and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `src/php/core-addons/admin-area/admin-area-addon.class.php:297` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/admin-area/admin-area-addon.class.php
+++ b/src/php/core-addons/admin-area/admin-area-addon.class.php
@@ -297 +297 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $type, home_url() ) )
 				wp_redirect( admin_url( "admin.php?page=wpca-list," . $type . "," . $post_type ) );
```

### ⚫ FILE_UPLOAD — `src/php/core-classes/addon-edit-content-page.class.php:1048` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/src/php/core-classes/addon-edit-content-page.class.php
+++ b/src/php/core-classes/addon-edit-content-page.class.php
@@ -1048 +1048 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload_result = wp_handle_upload($data['file'], ['test_form' => false]);
```

### ⚫ PATH_TRAVERSAL — `src/php/core-addons/admin-area/admin-area-addon.class.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/admin-area/admin-area-addon.class.php
+++ b/src/php/core-addons/admin-area/admin-area-addon.class.php
@@ -127 +127 @@
+// FIX: sanitize_file_name( basename( $htaccess_template_path ) ) + base-dir containment check
 @copy( $htaccess_template_path, $dest_htaccess_path );
```

### ⚫ OPEN_REDIRECT — `src/php/core-addons/status/status-addon.class.php:236` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/status/status-addon.class.php
+++ b/src/php/core-addons/status/status-addon.class.php
@@ -236 +236 @@
+                        // FIX: wp_safe_redirect( wp_validate_redirect( $PAGE_SLUG, home_url() ) )
                         wp_redirect(admin_url('admin.php?page=' . self::$PAGE_SLUG . '&tab=' . $current_section_id));
```

### ⚫ XSS — `src/php/core-addons/admin-area/templates/private-post-list-page.template.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/admin-area/templates/private-post-list-page.template.php
+++ b/src/php/core-addons/admin-area/templates/private-post-list-page.template.php
@@ -25 +25 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']) ?>"/>
```

### ⚫ XSS — `src/php/core-addons/log/templates/logs-page.template.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/log/templates/logs-page.template.php
+++ b/src/php/core-addons/log/templates/logs-page.template.php
@@ -15 +15 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']) ?>"/>
```

### ⚫ XSS — `src/php/core-addons/payments/templates/payments-page.template.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/php/core-addons/payments/templates/payments-page.template.php
+++ b/src/php/core-addons/payments/templates/payments-page.template.php
@@ -12 +12 @@
+        // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']) ?>"/>
```

---

```
======================================
Round Summary

Target:          customer-area
Version:         8.3.6
Finding:         xss via print
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 7
Root Cause:      do_action( 'cuar/core/admin/print-admin-page?page=' . $page, $this, $_GET['page'
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
