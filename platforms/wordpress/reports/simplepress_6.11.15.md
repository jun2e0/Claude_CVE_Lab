# Vulnerability Scan Report — `simplepress` v6.11.15

- Generated: 2026-09-20 00:45:26Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fd6f02dc2a945cab65e5cd1a6201ce8dfecbf568250759695b159fe3d10df7d8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 3 |
| 🟢 likely_true_positive_dataflow | 13 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 27 |
| ⚫ likely_false_positive | 29 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `admin/panel-forums/support/spa-forums-save.php:504` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/admin/panel-forums/support/spa-forums-save.php
+++ b/admin/panel-forums/support/spa-forums-save.php
@@ -504 +504 @@
+// FIX: json_decode($children) OR unserialize($children, ['allowed_classes' => false])
 $children = unserialize($children);
```

### 🟠 DESERIALIZE — `admin/panel-forums/support/spa-forums-save.php:567` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/admin/panel-forums/support/spa-forums-save.php
+++ b/admin/panel-forums/support/spa-forums-save.php
@@ -567 +567 @@
+// FIX: json_decode($children) OR unserialize($children, ['allowed_classes' => false])
 $children = unserialize($children);
```

### 🟠 LFI — `admin/panel-integration/ajax/spa-ajax-integration-langs.php:61` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/panel-integration/ajax/spa-ajax-integration-langs.php
+++ b/admin/panel-integration/ajax/spa-ajax-integration-langs.php
@@ -61 +61 @@
+		// FIX: use an allowlist; validate_file($fData) and restrict to a known base dir
 		$fData = file_get_contents($url);
```

### 🟠 LFI — `admin/panel-themes/forms/spa-themes-editor-form.php:34` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/panel-themes/forms/spa-themes-editor-form.php
+++ b/admin/panel-themes/forms/spa-themes-editor-form.php
@@ -34 +34 @@
+		// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 		$content = file_get_contents( $file );
```

### 🟠 DESERIALIZE — `forum/database/sp-db-management.php:97` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/forum/database/sp-db-management.php
+++ b/forum/database/sp-db-management.php
@@ -97 +97 @@
+// FIX: json_decode($postedits) OR unserialize($postedits, ['allowed_classes' => false])
 $postedits = (!empty($history)) ? unserialize($history) : array();
```

### 🟠 XSS — `sp-api/sp-api-class-spcrewrites.php:135` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/sp-api/sp-api-class-spcrewrites.php
+++ b/sp-api/sp-api-class-spcrewrites.php
@@ -135 +135 @@
+			// FIX: esc_html( $_GET['search'] )   /* or esc_attr / wp_kses_post depending on context */
 			if (isset($_GET['search']) && empty($_GET['forum'])) die();
```

### 🟠 LFI — `sp-api/sp-api-class-spcrewrites.php:337` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/sp-api/sp-api-class-spcrewrites.php
+++ b/sp-api/sp-api-class-spcrewrites.php
@@ -337 +337 @@
+			// FIX: use an allowlist; validate_file($_GET['include']) and restrict to a known base dir
 			if (isset($_GET['include']) ? SP()->rewrites->pageData['searchinclude'] = intval($_GET['include']) : SP()->rewrites->pageData['searchinclude'] = 1) ;
```

### 🟡 DESERIALIZE — `admin/panel-toolbox/ajax/spa-ajax-install-log.php:32` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/panel-toolbox/ajax/spa-ajax-install-log.php
+++ b/admin/panel-toolbox/ajax/spa-ajax-install-log.php
@@ -32 +32 @@
+// FIX: json_decode($section) OR unserialize($section, ['allowed_classes' => false])
 $section = unserialize($d->log_data);
```

### 🟡 SSRF — `admin/panel-toolbox/ajax/spa-ajax-license-check.php:105` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/panel-toolbox/ajax/spa-ajax-license-check.php
+++ b/admin/panel-toolbox/ajax/spa-ajax-license-check.php
@@ -105 +105 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( SP_Addon_STORE_URL, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `forum/content/classes/sp-view-class-spcmemberslist.php:329` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/forum/content/classes/sp-view-class-spcmemberslist.php
+++ b/forum/content/classes/sp-view-class-spcmemberslist.php
@@ -329 +329 @@
+// FIX: json_decode($m[$ugidx]) OR unserialize($m[$ugidx], ['allowed_classes' => false])
 $m[$ugidx]->members[$midx]->avatar          = unserialize($r->avatar);
```

### 🟢 RCE — `admin/library/spa-support.php:443` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $icon)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/library/spa-support.php
+++ b/admin/library/spa-support.php
@@ -443 +443 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $icon ) + allowlist
 $icon = call_user_func( array( SP()->saveFilters, $filter ), trim( $icon ) );
```

### 🟢 XSS — `admin/library/spa-tab-support.php:375` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $value)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/library/spa-tab-support.php
+++ b/admin/library/spa-tab-support.php
@@ -375 +375 @@
+// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 if ($value == true) echo "checked='checked' ";
```

### 🟢 FILE_DELETE — `admin/panel-integration/ajax/spa-ajax-integration-langs.php:52` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/admin/panel-integration/ajax/spa-ajax-integration-langs.php
+++ b/admin/panel-integration/ajax/spa-ajax-integration-langs.php
@@ -52 +52 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 $status = wp_delete_file($home);
```

### 🟢 PATH_TRAVERSAL — `admin/panel-integration/ajax/spa-ajax-integration-langs.php:67` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/admin/panel-integration/ajax/spa-ajax-integration-langs.php
+++ b/admin/panel-integration/ajax/spa-ajax-integration-langs.php
@@ -67 +67 @@
+// FIX: sanitize_file_name( basename( $status ) ) + base-dir containment check
 $status = file_put_contents($home, $fData);
```

### 🟢 DESERIALIZE — `admin/panel-permissions/forms/spa-permissions-edit-permission-form.php:66` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $role_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/admin/panel-permissions/forms/spa-permissions-edit-permission-form.php
+++ b/admin/panel-permissions/forms/spa-permissions-edit-permission-form.php
@@ -66 +66 @@
+// FIX: json_decode($role_auths) OR unserialize($role_auths, ['allowed_classes' => false])
 $role_auths = maybe_unserialize($role->role_auths);
```

### 🟢 RCE — `admin/panel-plugins/forms/spa-plugins-user-form.php:37` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $admin/$form/$reload/$save)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/panel-plugins/forms/spa-plugins-user-form.php
+++ b/admin/panel-plugins/forms/spa-plugins-user-form.php
@@ -37 +37 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $admin ) + allowlist
 call_user_func($admin);
```

### 🟢 XSS — `admin/panel-themes/forms/spa-themes-editor-form.php:68` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/panel-themes/forms/spa-themes-editor-form.php
+++ b/admin/panel-themes/forms/spa-themes-editor-form.php
@@ -68 +68 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 if ($template == $filename) echo '<span class="highlight">';
```

### 🟢 XSS — `admin/panel-themes/forms/spa-themes-editor-form.php:93` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/panel-themes/forms/spa-themes-editor-form.php
+++ b/admin/panel-themes/forms/spa-themes-editor-form.php
@@ -93 +93 @@
+// FIX: esc_html( $style )   /* or esc_attr / wp_kses_post depending on context */
 if ($style == $filename) echo '<span class="highlight">';
```

### 🟢 XSS — `admin/panel-themes/forms/spa-themes-editor-form.php:119` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/panel-themes/forms/spa-themes-editor-form.php
+++ b/admin/panel-themes/forms/spa-themes-editor-form.php
@@ -119 +119 @@
+// FIX: esc_html( $overlay )   /* or esc_attr / wp_kses_post depending on context */
 if ($overlay == $filename) echo '<span class="highlight">';
```

### 🟢 XXE — `admin/panel-toolbox/forms/spa-toolbox-changelog-form.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `SimpleXMLElement`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [multi-hop]: taint reaches SimpleXMLElement

**Suggested fix (diff):**

```diff
--- a/admin/panel-toolbox/forms/spa-toolbox-changelog-form.php
+++ b/admin/panel-toolbox/forms/spa-toolbox-changelog-form.php
@@ -42 +42 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $l = new SimpleXMLElement($c['body']);
```

### 🟢 XSS — `admin/panel-usergroups/support/spa-usergroups-prepare.php:78` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $filter)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/panel-usergroups/support/spa-usergroups-prepare.php
+++ b/admin/panel-usergroups/support/spa-usergroups-prepare.php
@@ -78 +78 @@
+// FIX: esc_html( $filter )   /* or esc_attr / wp_kses_post depending on context */
 <button class="sf-button<?php echo ($filter == '[0-9]') ? ' sf-active' : '' ?>" value="[0-9]">0 - 9</button>
```

### 🟢 LFI — `forum/content/classes/sp-view-class-spcsearchview.php:286` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/forum/content/classes/sp-view-class-spcsearchview.php
+++ b/forum/content/classes/sp-view-class-spcsearchview.php
@@ -286 +286 @@
+// FIX: use an allowlist; validate_file($s['include']) and restrict to a known base dir
 $s['include'] = SP()->rewrites->pageData['searchinclude'];
```

### 🟢 XSS — `forum/content/sp-member-view-functions.php:767` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/forum/content/sp-member-view-functions.php
+++ b/forum/content/sp-member-view-functions.php
@@ -767 +767 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 $out .= sp_InsertBreak('echo=0');
```

### 🔵 LFI — `admin/panel-themes/support/spa-themes-save.php:51` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/panel-themes/support/spa-themes-save.php
+++ b/admin/panel-themes/support/spa-themes-save.php
@@ -51 +51 @@
+			// FIX: use an allowlist; validate_file($theme) and restrict to a known base dir
 			require_once SPTHEMEBASEDIR.$theme.'/templates/spFunctions.php';
```

### 🔵 PATH_TRAVERSAL — `admin/panel-themes/support/spa-themes-save.php:252` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_put_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/panel-themes/support/spa-themes-save.php
+++ b/admin/panel-themes/support/spa-themes-save.php
@@ -252 +252 @@
+        // FIX: sanitize_file_name( basename( $real_path ) ) + base-dir containment check
         if (file_put_contents($real_path, $newcontent) !== false) {
```

### 🔵 FILE_UPLOAD — `admin/resources/jscript/ajaxupload/sf-iconset_uploader.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/resources/jscript/ajaxupload/sf-iconset_uploader.php
+++ b/admin/resources/jscript/ajaxupload/sf-iconset_uploader.php
@@ -60 +60 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( wp_handle_upload( $_FILES['uploadfile'], array( 'test_form' => false ) ) ) {
```

### 🔵 PATH_TRAVERSAL — `forum/profile/ajax/sp-ajax-profile-save.php:375` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile-save.php
+++ b/forum/profile/ajax/sp-ajax-profile-save.php
@@ -375 +375 @@
+			// FIX: sanitize_file_name( basename( $_FILES['avatar-upload'] ) ) + base-dir containment check
 			if (copy($_FILES['avatar-upload']['tmp_name'], $uploadfile)) {
```

### ⚪ XSS — `admin/panel-permissions/ajax/spa-ajax-permissions-help.php:17` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/panel-permissions/ajax/spa-ajax-permissions-help.php
+++ b/admin/panel-permissions/ajax/spa-ajax-permissions-help.php
@@ -17 +17 @@
+// FIX: esc_html( $_GET['role'] )   /* or esc_attr / wp_kses_post depending on context */
 if (!isset($_GET['role'])) die();
```

### ⚪ XSS — `admin/panel-promotions/ajax/spa-ajax-promotions-loader.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/panel-promotions/ajax/spa-ajax-promotions-loader.php
+++ b/admin/panel-promotions/ajax/spa-ajax-promotions-loader.php
@@ -9 +9 @@
+// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 if (preg_match('#'.basename(__FILE__).'#', $_SERVER['PHP_SELF'])) die('Access denied - you cannot directly call this file');
```

### ⚪ XSS — `admin/panel-promotions/forms/spa-promotions1-form.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/panel-promotions/forms/spa-promotions1-form.php
+++ b/admin/panel-promotions/forms/spa-promotions1-form.php
@@ -9 +9 @@
+// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 if (preg_match('#'.basename(__FILE__).'#', $_SERVER['PHP_SELF'])) die('Access denied - you cannot directly call this file');
```

### ⚪ XSS — `admin/panel-promotions/spa-promotions-display.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/panel-promotions/spa-promotions-display.php
+++ b/admin/panel-promotions/spa-promotions-display.php
@@ -9 +9 @@
+// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 if (preg_match('#'.basename(__FILE__).'#', $_SERVER['PHP_SELF'])) die('Access denied - you cannot directly call this file');
```

### ⚪ XSS — `admin/panel-promotions/spa-promotions.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/panel-promotions/spa-promotions.php
+++ b/admin/panel-promotions/spa-promotions.php
@@ -9 +9 @@
+// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 if (preg_match('#'.basename(__FILE__).'#', $_SERVER['PHP_SELF'])) die('Access denied - you cannot directly call this file');
```

### ⚪ FILE_UPLOAD — `admin/resources/jscript/ajaxupload/sf-uploader.php:60` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/resources/jscript/ajaxupload/sf-uploader.php
+++ b/admin/resources/jscript/ajaxupload/sf-uploader.php
@@ -60 +60 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $movefile = wp_handle_upload($_FILES['uploadfile'], array('test_form' => false));
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-admintoollinks.php:60` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-admintoollinks.php
+++ b/forum/content/ajax/sp-ajax-admintoollinks.php
@@ -60 +60 @@
+	// FIX: esc_html( $postid )   /* or esc_attr / wp_kses_post depending on context */
 	if (empty($postid)) die();
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-newpostpopup.php:19` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-newpostpopup.php
+++ b/forum/content/ajax/sp-ajax-newpostpopup.php
@@ -19 +19 @@
+// FIX: esc_html( $_GET['targetaction'] )   /* or esc_attr / wp_kses_post depending on context */
 if (!isset($_GET['targetaction'])) die();
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-newpostpopup.php:32` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-newpostpopup.php
+++ b/forum/content/ajax/sp-ajax-newpostpopup.php
@@ -32 +32 @@
+		// FIX: esc_html( $popup )   /* or esc_attr / wp_kses_post depending on context */
 		if ($popup) echo '<div id="spMainContainer">';
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-newpostpopup.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-newpostpopup.php
+++ b/forum/content/ajax/sp-ajax-newpostpopup.php
@@ -38 +38 @@
+		// FIX: esc_html( $popup )   /* or esc_attr / wp_kses_post depending on context */
 		if ($popup) echo '</div>';
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-newpostpopup.php:61` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-newpostpopup.php
+++ b/forum/content/ajax/sp-ajax-newpostpopup.php
@@ -61 +61 @@
+    // FIX: esc_html( $forum )   /* or esc_attr / wp_kses_post depending on context */
     if (empty($forum)) die();
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-permissions.php:18` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-permissions.php
+++ b/forum/content/ajax/sp-ajax-permissions.php
@@ -18 +18 @@
+// FIX: esc_html( $forumid )   /* or esc_attr / wp_kses_post depending on context */
 if (empty($forumid)) die();
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-permissions.php:21` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-permissions.php
+++ b/forum/content/ajax/sp-ajax-permissions.php
@@ -21 +21 @@
+// FIX: esc_html( $forumid )   /* or esc_attr / wp_kses_post depending on context */
 if (empty($forumid)) die();
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-quote.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-quote.php
+++ b/forum/content/ajax/sp-ajax-quote.php
@@ -22 +22 @@
+// FIX: esc_html( $forumid )   /* or esc_attr / wp_kses_post depending on context */
 if (empty($forumid) || empty($postid)) die();
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-quote.php:24` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-quote.php
+++ b/forum/content/ajax/sp-ajax-quote.php
@@ -24 +24 @@
+// FIX: esc_html( $forumid )   /* or esc_attr / wp_kses_post depending on context */
 if (!SP()->auths->get('reply_topics', $forumid)) die();
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-quote.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-quote.php
+++ b/forum/content/ajax/sp-ajax-quote.php
@@ -28 +28 @@
+// FIX: esc_html( $forumid )   /* or esc_attr / wp_kses_post depending on context */
 if (!SP()->auths->get('view_admin_posts', $forumid) && SP()->auths->forum_admin($post->user_id)) die();
```

### ⚪ XSS — `forum/content/ajax/sp-ajax-quote.php:29` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-quote.php
+++ b/forum/content/ajax/sp-ajax-quote.php
@@ -29 +29 @@
+// FIX: esc_html( $forumid )   /* or esc_attr / wp_kses_post depending on context */
 if (SP()->auths->get('view_own_admin_posts', $forumid) && !SP()->auths->forum_admin($post->user_id) && !SP()->auths->forum_mod($post->user_id) && SP()->user->thisUser->ID != $post->user_id) die();
```

### ⚪ LFI — `forum/library/sp-search.php:72` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/library/sp-search.php
+++ b/forum/library/sp-search.php
@@ -72 +72 @@
+	// FIX: use an allowlist; validate_file($param['include']) and restrict to a known base dir
 	$param['include'] = SP()->filters->integer($_POST['encompass']);
```

### ⚪ XSS — `forum/profile/ajax/sp-ajax-profile.php:80` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile.php
+++ b/forum/profile/ajax/sp-ajax-profile.php
@@ -80 +80 @@
+	// FIX: esc_html( $userid )   /* or esc_attr / wp_kses_post depending on context */
 	if (empty($userid)) die();
```

### ⚪ XSS — `forum/profile/ajax/sp-ajax-profile.php:89` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile.php
+++ b/forum/profile/ajax/sp-ajax-profile.php
@@ -89 +89 @@
+	// FIX: esc_html( $userid )   /* or esc_attr / wp_kses_post depending on context */
 	if (empty($userid)) die();
```

### ⚪ XSS — `forum/profile/ajax/sp-ajax-profile.php:107` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile.php
+++ b/forum/profile/ajax/sp-ajax-profile.php
@@ -107 +107 @@
+	// FIX: esc_html( $userid )   /* or esc_attr / wp_kses_post depending on context */
 	if (empty($userid)) die();
```

### ⚪ XSS — `forum/profile/ajax/sp-ajax-profile.php:124` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile.php
+++ b/forum/profile/ajax/sp-ajax-profile.php
@@ -124 +124 @@
+	// FIX: esc_html( $userid )   /* or esc_attr / wp_kses_post depending on context */
 	if (empty($userid)) die();
```

### ⚪ XSS — `forum/profile/ajax/sp-ajax-profile.php:137` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile.php
+++ b/forum/profile/ajax/sp-ajax-profile.php
@@ -137 +137 @@
+	// FIX: esc_html( $userid )   /* or esc_attr / wp_kses_post depending on context */
 	if (empty($userid)) die();
```

### ⚪ XSS — `forum/profile/ajax/sp-ajax-profile.php:188` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile.php
+++ b/forum/profile/ajax/sp-ajax-profile.php
@@ -188 +188 @@
+	// FIX: esc_html( $userid )   /* or esc_attr / wp_kses_post depending on context */
 	if (empty($userid)) die();
```

### ⚪ XSS — `forum/profile/ajax/sp-ajax-profile.php:235` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile.php
+++ b/forum/profile/ajax/sp-ajax-profile.php
@@ -235 +235 @@
+	// FIX: esc_html( $userid )   /* or esc_attr / wp_kses_post depending on context */
 	if (empty($userid)) die();
```

### ⚪ XSS — `forum/profile/ajax/sp-ajax-profile.php:444` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile.php
+++ b/forum/profile/ajax/sp-ajax-profile.php
@@ -444 +444 @@
+	// FIX: esc_html( $userid )   /* or esc_attr / wp_kses_post depending on context */
 	if (empty($userid)) die();
```

### ⚪ XSS — `forum/profile/ajax/sp-ajax-profile.php:490` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile.php
+++ b/forum/profile/ajax/sp-ajax-profile.php
@@ -490 +490 @@
+	// FIX: esc_html( $userid )   /* or esc_attr / wp_kses_post depending on context */
 	if (empty($userid)) die();
```

### 🔶 FILE_UPLOAD — `admin/panel-integration/ajax/spa-ajax-integration-langs.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in spa_download_language_file (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `admin/panel-themes/support/spa-themes-save.php:235` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in spa_save_editor_data (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `admin/panel-plugins/support/spa-plugins-save.php:139` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from SLASHED-REQUEST in spa_save_plugin_userdata - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/panel-toolbox/forms/spa-toolbox-changelog-form.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/panel-toolbox/forms/spa-toolbox-changelog-form.php
+++ b/admin/panel-toolbox/forms/spa-toolbox-changelog-form.php
@@ -23 +23 @@
+// FIX: wp_http_validate_url( $c ) + host allowlist before the request
 $c = wp_remote_get('https://simple-press.com/downloads/simple-press/changelogs/'.$cFile);
```

### ⚫ OPEN_REDIRECT — `sp-api/sp-api-class-spcrewrites.php:572` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/sp-api/sp-api-class-spcrewrites.php
+++ b/sp-api/sp-api-class-spcrewrites.php
@@ -572 +572 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 					wp_redirect(preg_replace('|^http://|', 'https://', htmlspecialchars($_SERVER['REQUEST_URI'], ENT_QUOTES, 'UTF-8')));
```

### ⚫ OPEN_REDIRECT — `sp-api/sp-api-class-spcrewrites.php:575` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/sp-api/sp-api-class-spcrewrites.php
+++ b/sp-api/sp-api-class-spcrewrites.php
@@ -575 +575 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_HOST'], home_url() ) )
 					wp_redirect('https://'.htmlspecialchars($_SERVER['HTTP_HOST'], ENT_QUOTES, 'UTF-8').htmlspecialchars($_SERVER['REQUEST_URI'], ENT_QUOTES, 'UTF-8'));
```

### ⚫ SSRF — `admin/panel-toolbox/forms/spa-toolbox-changelog-form.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/panel-toolbox/forms/spa-toolbox-changelog-form.php
+++ b/admin/panel-toolbox/forms/spa-toolbox-changelog-form.php
@@ -38 +38 @@
+// FIX: wp_http_validate_url( $c ) + host allowlist before the request
 $c = wp_remote_get('https://simple-press.com/downloads/simple-press/changelogs/log-index.xml');
```

### ⚫ XSS — `admin/help/search/spa-ajax-keywords.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/help/search/spa-ajax-keywords.php
+++ b/admin/help/search/spa-ajax-keywords.php
@@ -33 +33 @@
+			// FIX: esc_html( $keyword )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="codex-head">'.esc_html($keyword).'</div>';
```

### ⚫ XSS — `admin/panel-components/ajax/spa-ajax-components-loader.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/panel-components/ajax/spa-ajax-components-loader.php
+++ b/admin/panel-components/ajax/spa-ajax-components-loader.php
@@ -68 +68 @@
+					// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html(spa_update_specialrank(SP()->filters->integer($_GET['id'])));
```

### ⚫ XSS — `admin/panel-components/ajax/spa-ajax-components-loader.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/panel-components/ajax/spa-ajax-components-loader.php
+++ b/admin/panel-components/ajax/spa-ajax-components-loader.php
@@ -71 +71 @@
+					// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html(spa_add_special_rank_member(SP()->filters->integer($_GET['id'])));
```

### ⚫ XSS — `admin/panel-components/ajax/spa-ajax-components-loader.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/panel-components/ajax/spa-ajax-components-loader.php
+++ b/admin/panel-components/ajax/spa-ajax-components-loader.php
@@ -74 +74 @@
+					// FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 					echo esc_html(spa_del_special_rank_member(SP()->filters->integer($_GET['id'])));
```

### ⚫ XSS — `admin/panel-plugins/ajax/spa-ajax-plugins-loader.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/panel-plugins/ajax/spa-ajax-plugins-loader.php
+++ b/admin/panel-plugins/ajax/spa-ajax-plugins-loader.php
@@ -56 +56 @@
+		// FIX: esc_html( $_GET['func'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo esc_html(spa_save_plugin_userdata(SP()->filters->str($_GET['func'])));
```

### ⚫ XSS — `admin/panel-plugins/spa-plugins.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/panel-plugins/spa-plugins.php
+++ b/admin/panel-plugins/spa-plugins.php
@@ -60 +60 @@
+					// FIX: esc_html( $plugin )   /* or esc_attr / wp_kses_post depending on context */
 					window.location = '<?php echo esc_js(SPADMINPLUGINS."&plugin=$plugin&action=uninstall_confirmed&sfnonce=".wp_create_nonce('forum-adminform_plugins')); ?>';
```

### ⚫ XSS — `admin/panel-plugins/spa-plugins.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/panel-plugins/spa-plugins.php
+++ b/admin/panel-plugins/spa-plugins.php
@@ -63 +63 @@
+					// FIX: esc_html( $plugin )   /* or esc_attr / wp_kses_post depending on context */
 					window.location = '<?php echo esc_js(SPADMINPLUGINS."&plugin=$plugin&action=uninstall_cancelled&sfnonce=".wp_create_nonce('forum-adminform_plugins')); ?>';
```

### ⚫ XSS — `admin/panel-plugins/spa-plugins.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/panel-plugins/spa-plugins.php
+++ b/admin/panel-plugins/spa-plugins.php
@@ -76 +76 @@
+					// FIX: esc_html( $plugin )   /* or esc_attr / wp_kses_post depending on context */
 					title: '<?php echo esc_js($plugin); ?>',
```

### ⚫ XSS — `admin/panel-themes/forms/spa-themes-editor-form.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/panel-themes/forms/spa-themes-editor-form.php
+++ b/admin/panel-themes/forms/spa-themes-editor-form.php
@@ -135 +135 @@
+	// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<input type="hidden" name="file" value="' . esc_attr($file) . '" />';
```

### ⚫ XSS — `admin/panel-toolbox/ajax/spa-ajax-install-log.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/panel-toolbox/ajax/spa-ajax-install-log.php
+++ b/admin/panel-toolbox/ajax/spa-ajax-install-log.php
@@ -30 +30 @@
+		// FIX: esc_html( $log )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p>'.esc_html(SP()->primitives->admin_text('Version')).': '.esc_html($log).'</p>';
```

### ⚫ XSS — `forum/content/ajax/sp-ajax-permissions.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/forum/content/ajax/sp-ajax-permissions.php
+++ b/forum/content/ajax/sp-ajax-permissions.php
@@ -55 +55 @@
+// FIX: esc_html( $forumid )   /* or esc_attr / wp_kses_post depending on context */
 echo "<p><input type='button' id='spClosePerms".esc_html($forumid)."' class='spSubmit spClosePermissions' value='".esc_html(SP()->primitives->front_text('Close'))."' data-forumid='".esc_html($forumid)."' /></p>";
```

### ⚫ XSS — `forum/profile/ajax/sp-ajax-profile.php:364` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/forum/profile/ajax/sp-ajax-profile.php
+++ b/forum/profile/ajax/sp-ajax-profile.php
@@ -364 +364 @@
+				// FIX: esc_html( $thisName )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_html($thisName).' <small>('.esc_html(SP()->memberData->get($userid, 'display_name')).')</small>';
```

### ⚫ XSS — `sp-startup/install/sp-install.php:474` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -474 +474 @@
+			// FIX: esc_html( $phase )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<h5>'.esc_html(SP()->primitives->admin_text('Phase')).' - '.esc_html($phase).' - ';
```

### ⚫ XSS — `sp-startup/install/sp-install.php:486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -486 +486 @@
+			// FIX: esc_html( $phase )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<h5>'.esc_html(SP()->primitives->admin_text('Phase')).' - '.esc_html($phase).' - ';
```

### ⚫ XSS — `sp-startup/install/sp-install.php:505` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -505 +505 @@
+			// FIX: esc_html( $phase )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<h5>'.esc_html(SP()->primitives->admin_text('Phase')).' - '.esc_html($phase).' - ';
```

### ⚫ XSS — `sp-startup/install/sp-install.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -538 +538 @@
+			// FIX: esc_html( $phase )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<h5>'.esc_html(SP()->primitives->admin_text('Phase')).' - '.esc_html($phase).' - ';
```

### ⚫ XSS — `sp-startup/install/sp-install.php:925` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -925 +925 @@
+			// FIX: esc_html( $phase )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<h5>'.esc_html(SP()->primitives->admin_text('Phase')).' - '.esc_html($phase).' - ';
```

### ⚫ XSS — `sp-startup/install/sp-install.php:936` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -936 +936 @@
+			// FIX: esc_html( $phase )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<h5>'.esc_html(SP()->primitives->admin_text('Phase')).' - '.esc_html($phase).' - ';
```

### ⚫ XSS — `sp-startup/install/sp-install.php:1014` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -1014 +1014 @@
+			// FIX: esc_html( $phase )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<h5>'.esc_html(SP()->primitives->admin_text('Phase')).' - '.esc_html($phase).' - ';
```

### ⚫ XSS — `sp-startup/install/sp-install.php:1035` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -1035 +1035 @@
+			// FIX: esc_html( $phase )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<h5>'.esc_html(SP()->primitives->admin_text('Phase')).' - '.esc_html($phase).' - ';
```

### ⚫ XSS — `sp-startup/install/sp-install.php:1036` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -1036 +1036 @@
+			// FIX: esc_html( $subphase )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html(SP()->primitives->admin_text('Members data created for existing users').' '.(($subphase - 1) * 200 + 1).' - '.($subphase * 200).'</h5>');
```

### ⚫ XSS — `sp-startup/install/sp-install.php:1078` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -1078 +1078 @@
+			// FIX: esc_html( $phase )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<h5>'.esc_html(SP()->primitives->admin_text('Phase')).' - '.esc_html($phase).' - ';
```

### ⚫ XSS — `sp-startup/install/sp-install.php:1102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/install/sp-install.php
+++ b/sp-startup/install/sp-install.php
@@ -1102 +1102 @@
+			// FIX: esc_html( $phase )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<h5>'.esc_html(SP()->primitives->admin_text('Phase')).' - '.esc_html($phase).' - ';
```

### ⚫ XSS — `sp-startup/sp-load-install.php:291` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/sp-load-install.php
+++ b/sp-startup/sp-load-install.php
@@ -291 +291 @@
+            // FIX: esc_html( $phpfile )   /* or esc_attr / wp_kses_post depending on context */
             echo 'spj.performInstall("' . esc_url_raw($phpfile) . '", "' . esc_js($pass) . '", "' . esc_js($curr) . '", "' . esc_js($subphases) . '", "' . esc_js($nextsubphase) . '", "' . esc_js($image) . '", "' . esc_js($messages) . '", "' . esc_js(SP_FOLDER_NAME) . '");' . "\n";
```

### ⚫ XSS — `sp-startup/sp-load-install.php:340` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sp-startup/sp-load-install.php
+++ b/sp-startup/sp-load-install.php
@@ -340 +340 @@
+            // FIX: esc_html( $phpfile )   /* or esc_attr / wp_kses_post depending on context */
             echo 'spj.performUpgrade("' . esc_url_raw($phpfile) . '", "' . esc_js($current_build) . '", "' . esc_js($targetbuild) . '", "' . esc_js($current_build) . '", "' . esc_js($image) . '", "' . esc_js($messages) . '", "' . esc_js(SP()->spPermalinks->get_url()) . '", "' . esc_js(SP_FOLDER_NAME) . '");' . "\n";
```

---

```
======================================
Round Summary

Target:          simplepress
Version:         6.11.15
Finding:         deserialize via unserialize
Status:          likely_true_positive
Candidates:      57  FalsePositives(x-verified): 29
Root Cause:      $children = unserialize($children);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
