# Vulnerability Scan Report — `youtube-showcase` v4.0.4

- Generated: 2026-08-04 02:21:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f9b91f2972d661bc924999dd262f49dc256fb609e77960ea85d0356111f333b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `assets/ext/filepicker/upload.php:63` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/assets/ext/filepicker/upload.php
+++ b/assets/ext/filepicker/upload.php
@@ -63 +63 @@
+                                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                                 $file = wp_handle_upload($_FILES['file'], array('test_form' => false));
```

### 🟠 AUTH_BYPASS — `includes/emd-form-builder-lite/emd-form-functions.php:381` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `loose_secret_compare`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches loose_secret_compare with no sanitizer/guard on the path. Dataflow: AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches loose_secret_compare

**Suggested fix (diff):**

```diff
--- a/includes/emd-form-builder-lite/emd-form-functions.php
+++ b/includes/emd-form-builder-lite/emd-form-functions.php
@@ -381 +381 @@
+		// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 		if($token == $_GET['token']){
```

### 🟢 XSS — `includes/emd-form-builder-lite/emd-form-settings.php:336` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $fcontent)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/emd-form-builder-lite/emd-form-settings.php
+++ b/includes/emd-form-builder-lite/emd-form-settings.php
@@ -336 +336 @@
+// FIX: esc_html( $tab_fields )   /* or esc_attr / wp_kses_post depending on context */
 echo emd_form_builder_lite_show_setting($tab_fields,$fcontent);
```

### 🔵 FILE_UPLOAD — `assets/ext/emd-meta-box/inc/fields/plupload-image.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/assets/ext/emd-meta-box/inc/fields/plupload-image.php
+++ b/assets/ext/emd-meta-box/inc/fields/plupload-image.php
@@ -39 +39 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$file_attr  = wp_handle_upload($_FILES['async-upload'], array( 'test_form' => false ) );
```

### 🔵 FILE_UPLOAD — `assets/ext/emd-meta-box/inc/fields/plupload-image.php:64` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches wp_insert_attachment, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/assets/ext/emd-meta-box/inc/fields/plupload-image.php
+++ b/assets/ext/emd-meta-box/inc/fields/plupload-image.php
@@ -64 +64 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$id = wp_insert_attachment( $attachment, $file_attr['file'], $post_id );
```

### 🔵 OPTIONS_WRITE — `includes/admin/shortcode-list-functions.php:106` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/shortcode-list-functions.php
+++ b/includes/admin/shortcode-list-functions.php
@@ -106 +106 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option(sanitize_text_field($_GET['app']) . '_user_shortcodes',$user_shortcodes);
```

### 🔵 AUTH_BYPASS — `includes/emd-form-builder-lite/emd-form-frontend.php:1952` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches wp_set_current_user, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/emd-form-builder-lite/emd-form-frontend.php
+++ b/includes/emd-form-builder-lite/emd-form-frontend.php
@@ -1952 +1952 @@
+				// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 				wp_set_current_user($user_id, sanitize_text_field($_POST['emd_user_login']));
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/plugin-feedback-functions.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:youtube_showcase_show_rateme`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax youtube_showcase_show_rateme_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/widget-functions.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:emd_get_widg_pagenum`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler emd_get_widg_pagenum() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/emd-form-builder-lite/emd-form-frontend.php:10` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:emd_formb_lite_submit_ajax_form`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler emd_formb_lite_submit_ajax_form() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['emd_form'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/emd-form-builder-lite/emd-form-frontend.php:1931` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:emd_lite_process_login`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler emd_form_builder_lite_process_login() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['emd_login_form'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/emd-form-builder-lite/emd-form-frontend.php:1932` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:emd_lite_process_login`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax emd_form_builder_lite_process_login() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/emd-form-builder-lite/emd-form-functions.php:657` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:emd_form_builder_lite_pagenum`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler emd_form_builder_lite_pagenum() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['emd_form'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/plugin-feedback-functions.php:348` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-feedback-functions.php
+++ b/includes/plugin-feedback-functions.php
@@ -348 +348 @@
+// FIX: wp_http_validate_url( $resp ) + host allowlist before the request
 $resp = wp_remote_post('https://api.emarketdesign.com/deactivate_info.php', $args);
```

### ⚫ XSS — `assets/ext/filepicker/upload.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/ext/filepicker/upload.php
+++ b/assets/ext/filepicker/upload.php
@@ -66 +66 @@
+                                        // FIX: esc_html( $file['error'] )   /* or esc_attr / wp_kses_post depending on context */
                                         echo esc_html($file['error']);
```

### ⚫ XSS — `includes/admin/wpas-btn-functions.php:178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/wpas-btn-functions.php
+++ b/includes/admin/wpas-btn-functions.php
@@ -178 +178 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<form id="add-wpas-component" class="media-upload-form type-form validate" data-from="<?php echo esc_attr((!empty($_GET['page']) && preg_match('/_shortcodes$/',$_GET['page'])) ? 'admin': 'pages'); ?>" data-app="<?php echo esc_attr((!empty($_GET['page']) && preg_match('/_shortcodes$/',$_GET['page'])) ? preg_replace('/_shortcodes$/','',$_GET['page']) : ''); ?>">
```

---

```
======================================
Round Summary

Target:          youtube-showcase
Version:         4.0.4
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      13  FalsePositives(x-verified): 3
Root Cause:      $file = wp_handle_upload($_FILES['file'], array('test_form' => false));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
