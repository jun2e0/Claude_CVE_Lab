# Vulnerability Scan Report — `user-private-files` v2.2.0

- Generated: 2026-10-06 05:57:56Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ed7bfc63122a7357cdfe4883a323ba1e57e85b2c1daa938fca3f6881ba7bffc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 14 |
| 🟣 authz_review | 16 |
| 🔵 inconclusive_authgated | 13 |
| 🟣 authz_review | 16 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `dl-file.php:181` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/dl-file.php
+++ b/dl-file.php
@@ -181 +181 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 readfile( $file );
```

### 🔵 XSS — `admin/settings.php:42` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -42 +42 @@
+			// FIX: esc_html( $active_menu )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo get_admin_url(); ?>admin.php?page=upvf-free&tab=settings" class="tabs <?php echo ($active_menu == 'settings' ? 'upfp_active' : ''); ?>"><i class="fa-solid fa-gear"></i> Settings</a>
```

### 🔵 XSS — `admin/settings.php:43` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -43 +43 @@
+			// FIX: esc_html( $active_menu )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo get_admin_url(); ?>admin.php?page=upvf-free&tab=upload" class="tabs <?php echo ($active_menu == 'upload' ? 'upfp_active' : ''); ?>"><i class="fa-solid fa-gear"></i> Upload</a>
```

### 🔵 XSS — `admin/settings.php:44` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -44 +44 @@
+			// FIX: esc_html( $active_menu )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo get_admin_url(); ?>admin.php?page=upvf-free&tab=storage" class="tabs <?php echo ($active_menu == 'storage' ? 'upfp_active' : ''); ?>"><i class="fa-solid fa-boxes-packing"></i> Storage</a>
```

### 🔵 XSS — `admin/settings.php:45` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -45 +45 @@
+			// FIX: esc_html( $active_menu )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo get_admin_url(); ?>admin.php?page=upvf-free&tab=login" class="tabs <?php echo ($active_menu == 'login' ? 'upfp_active' : ''); ?>"><i class="fa-solid fa-user-shield"></i> Log In</a>
```

### 🔵 XSS — `admin/settings.php:46` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -46 +46 @@
+			// FIX: esc_html( $active_menu )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo get_admin_url(); ?>admin.php?page=upvf-free&tab=register" class="tabs <?php echo ($active_menu == 'register' ? 'upfp_active' : ''); ?>"><i class="fa-solid fa-user-plus"></i> Registration</a>
```

### 🔵 XSS — `admin/settings.php:47` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -47 +47 @@
+			// FIX: esc_html( $active_menu )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo get_admin_url(); ?>admin.php?page=upvf-free&tab=customizer" class="tabs <?php echo ($active_menu == 'customizer' ? 'upfp_active' : ''); ?>"><i class="fa-solid fa-palette"></i> Customizer</a>
```

### 🔵 XSS — `admin/settings.php:48` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -48 +48 @@
+			// FIX: esc_html( $active_menu )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo get_admin_url(); ?>admin.php?page=upvf-free&tab=fields" class="tabs <?php echo ($active_menu == 'fields' ? 'upfp_active' : ''); ?>"><i class="fa-solid fa-tag"></i> Custom Tags</a>
```

### 🔵 OPTIONS_WRITE — `admin/settings.php:95` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -95 +95 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option('upfp_email_subject', $upfp_email_subject);
```

### 🔵 OPTIONS_WRITE — `admin/settings.php:102` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -102 +102 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option('upfp_email_content', $upfp_email_content);
```

### 🔵 FILE_UPLOAD — `inc/classic-user-functions.php:57` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/classic-user-functions.php
+++ b/inc/classic-user-functions.php
@@ -57 +57 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$upload_file = move_uploaded_file($uploaded_file, $upload_path . $filename);
```

### 🔵 LFI — `inc/functions-file.php:76` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/functions-file.php
+++ b/inc/functions-file.php
@@ -76 +76 @@
+						// FIX: use an allowlist; validate_file($upload_file) and restrict to a known base dir
 						$upload_file = wp_upload_bits($filename, null, file_get_contents($_FILES["docfile"]["tmp_name"]));
```

### 🔵 FILE_UPLOAD — `inc/functions-file.php:76` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 3 engines agree input reaches wp_upload_bits, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/functions-file.php
+++ b/inc/functions-file.php
@@ -76 +76 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						$upload_file = wp_upload_bits($filename, null, file_get_contents($_FILES["docfile"]["tmp_name"]));
```

### 🔵 FILE_UPLOAD — `inc/functions-file.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches wp_insert_attachment, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/functions-file.php
+++ b/inc/functions-file.php
@@ -87 +87 @@
+							// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 							$attach_id = wp_insert_attachment( $attachment, $upload_file['file'], 0 );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/classic-user-functions.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:classic_upload_doc_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax classic_upload_doc_callback() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/classic-user-functions.php:101` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dpk_upvf_update_doc`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax dpk_upvf_update_doc() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/classic-user-functions.php:164` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dpk_upvf_rmv_access`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax dpk_upvf_rmv_access() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/classic-user-functions.php:216` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dpk_upvf_rmv_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax dpk_upvf_rmv_file() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-file.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_upload_doc_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax upvf_pro_upload_doc_callback() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-file.php:631` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_rename_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax upvf_pro_rename_file() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-file.php:665` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_update_file_dsc`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax upvf_pro_update_file_dsc() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-file.php:699` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_rmv_access`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax upvf_pro_rmv_access() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-file.php:744` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_delete_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax upvf_pro_delete_file() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-file.php:856` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_move_file`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax upvf_pro_move_file() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-folder.php:457` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_new_flder_callback`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax upvf_pro_new_flder_callback() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-folder.php:544` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_rename_folder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax upvf_pro_rename_folder() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-folder.php:579` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_move_folder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax upvf_pro_move_folder() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-folder.php:992` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_rmv_fldr_access`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax upvf_pro_rmv_fldr_access() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-folder.php:1048` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_delete_folder`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax upvf_pro_delete_folder() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/functions-folder.php:1155` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upvf_pro_empty_trash`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. Authenticated ajax upvf_pro_empty_trash() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `actions.php:20` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=upf_foldr_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/functions-file.php:877` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=upf_foldr_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/functions-folder.php:500` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=upf_parent_fldr, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/functions-folder.php:601` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=upf_parent_fldr, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/classic-user-functions.php:17` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler classic_upload_doc_callback is [PUBLIC | HIGH] with guard=upfp_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/classic-user-functions.php:220` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dpk_upvf_rmv_file is [PUBLIC | HIGH] with guard=upfp_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/functions-file.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upvf_pro_upload_doc_callback is [PUBLIC | HIGH] with guard=upfp_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/functions-file.php:636` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upvf_pro_rename_file is [PUBLIC | HIGH] with guard=upfp_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/functions-file.php:670` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upvf_pro_update_file_dsc is [PUBLIC | HIGH] with guard=upfp_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/functions-file.php:748` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upvf_pro_delete_file is [PUBLIC | HIGH] with guard=upfp_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/functions-folder.php:462` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upvf_pro_new_flder_callback is [PUBLIC | HIGH] with guard=upfp_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/functions-folder.php:549` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upvf_pro_rename_folder is [PUBLIC | HIGH] with guard=upfp_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/functions-folder.php:1053` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upvf_pro_delete_folder is [PUBLIC | HIGH] with guard=upfp_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/functions-folder.php:1160` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upvf_pro_empty_trash is [PUBLIC | HIGH] with guard=upfp_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/settings.php:501` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -501 +501 @@
+									// FIX: esc_html( $upfp_email_subject )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="text" name="upfp_email_subject_field" id="upfp_email_subject_field" class="upfp_input" placeholder="e.g. {user} shared a file / folder with you on <?php echo get_bloginfo( 'name' ); ?>" value="<?php echo esc_html( $upfp_email_subject ); ?>">
```

### ⚫ XSS — `admin/settings.php:512` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -512 +512 @@
+									// FIX: esc_html( $upfp_email_content )   /* or esc_attr / wp_kses_post depending on context */
 									<textarea name="upfp_email_content_field" id="upfp_email_content_field" class="upfp_input" rows="5" placeholder="e.g. {user} shared a file / folder with you on <?php echo get_bloginfo( 'name' ); ?>. Login and check your files"><?php echo esc_html( $upfp_email_content ); ?></textarea>
```

---

```
======================================
Round Summary

Target:          user-private-files
Version:         2.2.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      44  FalsePositives(x-verified): 2
Root Cause:      readfile( $file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
