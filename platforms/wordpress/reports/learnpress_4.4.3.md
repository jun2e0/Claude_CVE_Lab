# Vulnerability Scan Report — `learnpress` v4.4.3

- Generated: 2026-07-30 01:37:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4246d2f4cb6dff16fe4a561dfab0a8a064fb571711dffeaf595b4ad1135084ce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 8 |
| 🟢 likely_true_positive_dataflow | 8 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 20 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php:192` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php
+++ b/inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php
@@ -192 +192 @@
+// FIX: esc_html( $total )   /* or esc_attr / wp_kses_post depending on context */
 echo '<span class="selected-filter">' . $total . '</span>';
```

### 🟡 FILE_UPLOAD — `inc/Ajax/AI/OpenAiAjax.php:514` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/Ajax/AI/OpenAiAjax.php
+++ b/inc/Ajax/AI/OpenAiAjax.php
@@ -514 +514 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_sideload( $file_array, $post_id );
```

### 🟡 XSS — `inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php:205` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php
+++ b/inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php
@@ -205 +205 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(
```

### 🟡 XSS — `inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php:220` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php
+++ b/inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php
@@ -220 +220 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(
```

### 🟡 XSS — `inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php:254` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php
+++ b/inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php
@@ -254 +254 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(
```

### 🟡 XSS — `inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php:269` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php
+++ b/inc/ExternalPlugin/Elementor/Widgets/Course/FilterCourseElementor.php
@@ -269 +269 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf(
```

### 🟡 XSS — `inc/TemplateHooks/Admin/AdminListStudentsEnrolled.php:129` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/TemplateHooks/Admin/AdminListStudentsEnrolled.php
+++ b/inc/TemplateHooks/Admin/AdminListStudentsEnrolled.php
@@ -129 +129 @@
+// FIX: esc_html( $section )   /* or esc_attr / wp_kses_post depending on context */
 echo Template::combine_components( $section );
```

### 🟡 XSS — `inc/admin/class-lp-install-sample-data.php:151` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-lp-install-sample-data.php
+++ b/inc/admin/class-lp-install-sample-data.php
@@ -151 +151 @@
+// FIX: esc_html( $course_id )   /* or esc_attr / wp_kses_post depending on context */
 <?php printf( __( 'The Course "%s" has been created', 'learnpress' ), get_the_title( $course_id ) ); ?>
```

### 🟡 XSS — `inc/lp-webhooks.php:85` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/lp-webhooks.php
+++ b/inc/lp-webhooks.php
@@ -85 +85 @@
+// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 printf( __( 'LearnPress webhook %s process completed', 'learnpress' ), $k );
```

### 🟢 FILE_UPLOAD — `inc/Ajax/AI/OpenAiAjax.php:497` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/inc/Ajax/AI/OpenAiAjax.php
+++ b/inc/Ajax/AI/OpenAiAjax.php
@@ -497 +497 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $tmp      = download_url( $image_url );
```

### 🟢 PATH_TRAVERSAL — `inc/Ajax/AI/OpenAiAjax.php:504` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/inc/Ajax/AI/OpenAiAjax.php
+++ b/inc/Ajax/AI/OpenAiAjax.php
@@ -504 +504 @@
+// FIX: sanitize_file_name( basename( $tmp ) ) + base-dir containment check
 file_put_contents( $tmp, $decoded_image );
```

### 🟢 RCE — `inc/Ajax/LoadContentViaAjax.php:62` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/Ajax/LoadContentViaAjax.php
+++ b/inc/Ajax/LoadContentViaAjax.php
@@ -62 +62 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 $data = call_user_func( [ $class, $method ], $args );
```

### 🟢 LFI — `inc/admin/editor/class-lp-admin-editor.php:33` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $type)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/inc/admin/editor/class-lp-admin-editor.php
+++ b/inc/admin/editor/class-lp-admin-editor.php
@@ -33 +33 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 include_once $file;
```

### 🟢 LFI — `inc/class-lp-file-system.php:188` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $path)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/class-lp-file-system.php
+++ b/inc/class-lp-file-system.php
@@ -188 +188 @@
+// FIX: use an allowlist; validate_file($output) and restrict to a known base dir
 $output = @file_get_contents( $path );
```

### 🟢 FILE_UPLOAD — `inc/class-lp-file-system.php:366` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $url)]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/inc/class-lp-file-system.php
+++ b/inc/class-lp-file-system.php
@@ -366 +366 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 return download_url( $url, $timeout, $signature_verification );
```

### 🟢 DESERIALIZE — `inc/class-lp-helper.php:24` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $string)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/class-lp-helper.php
+++ b/inc/class-lp-helper.php
@@ -24 +24 @@
+// FIX: json_decode($unserialized) OR unserialize($unserialized, ['allowed_classes' => false])
 $unserialized = maybe_unserialize( $string );
```

### 🟢 DESERIALIZE — `inc/class-lp-helper.php:32` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $string)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/class-lp-helper.php
+++ b/inc/class-lp-helper.php
@@ -32 +32 @@
+// FIX: json_decode($unserialized) OR unserialize($unserialized, ['allowed_classes' => false])
 $unserialized = maybe_unserialize( $string );
```

### ⚪ RCE — `inc/lp-template-functions.php:829` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/lp-template-functions.php
+++ b/inc/lp-template-functions.php
@@ -829 +829 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 		extract( $args );
```

### ⚪ LFI — `inc/lp-template-functions.php:1002` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/lp-template-functions.php
+++ b/inc/lp-template-functions.php
@@ -1002 +1002 @@
+// FIX: use an allowlist; validate_file($name) and restrict to a known base dir
 function learn_press_admin_view( $name, $args = array(), $include_once = false, $return = false ) {
```

### ⚪ RCE — `inc/lp-template-functions.php:1009` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/lp-template-functions.php
+++ b/inc/lp-template-functions.php
@@ -1009 +1009 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 		is_array( $args ) && extract( $args );
```

### ⚪ LFI — `templates/single-course.php:37` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/single-course.php
+++ b/templates/single-course.php
@@ -37 +37 @@
+	// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 	$args['include'] = isset( $_REQUEST['p'] ) ? [ (int) $_REQUEST['p'] ] : [ (int) $_REQUEST['preview_id'] ];
```

## Cross-verified false positives

### ⚫ LFI — `inc/class-lp-request-handler.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $type)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/class-lp-request-handler.php
+++ b/inc/class-lp-request-handler.php
@@ -250 +250 @@
+				// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 				$data = file_get_contents( 'php://input' );
```

### ⚫ DESERIALIZE — `inc/class-lp-request-handler.php:523` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/inc/class-lp-request-handler.php
+++ b/inc/class-lp-request-handler.php
@@ -523 +523 @@
+			// FIX: json_decode($cookie) OR unserialize($cookie, ['allowed_classes' => false])
 			$cookie = isset( $_COOKIE['LP'] ) ? maybe_unserialize( $_COOKIE['LP'] ) : array();
```

### ⚫ XSS — `inc/admin/lp-admin-actions.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/lp-admin-actions.php
+++ b/inc/admin/lp-admin-actions.php
@@ -172 +172 @@
+				// FIX: esc_html( $_GET['post_type'] )   /* or esc_attr / wp_kses_post depending on context */
 				href = 'edit.php?post_type=<?php echo esc_js( $_GET['post_type'] ); ?>',
```

### ⚫ XSS — `inc/admin/views/search-author-field.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/search-author-field.php
+++ b/inc/admin/views/search-author-field.php
@@ -43 +43 @@
+	// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `inc/admin/views/search-author-field.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/search-author-field.php
+++ b/inc/admin/views/search-author-field.php
@@ -46 +46 @@
+	// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `inc/admin/views/search-author-field.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/search-author-field.php
+++ b/inc/admin/views/search-author-field.php
@@ -49 +49 @@
+	// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `inc/admin/views/search-author-field.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/views/search-author-field.php
+++ b/inc/admin/views/search-author-field.php
@@ -52 +52 @@
+	// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ OPEN_REDIRECT — `inc/class-lp-forms-handler.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-lp-forms-handler.php
+++ b/inc/class-lp-forms-handler.php
@@ -135 +135 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $url_redirect, home_url() ) )
 					wp_redirect( wp_validate_redirect( $url_redirect, LP_Helper::getUrlCurrent() ) );
```

### ⚫ OPEN_REDIRECT — `inc/class-lp-forms-handler.php:230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-lp-forms-handler.php
+++ b/inc/class-lp-forms-handler.php
@@ -230 +230 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $url_redirect, home_url() ) )
 			wp_redirect( wp_validate_redirect( $url_redirect, LP_Helper::getUrlCurrent() ) );
```

### ⚫ XSS — `inc/user/lp-user-functions.php:1319` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/user/lp-user-functions.php
+++ b/inc/user/lp-user-functions.php
@@ -1319 +1319 @@
+					// FIX: esc_html( $_POST['reg_first_name'] )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( wp_unslash( $_POST['reg_first_name'] ?? '' ) ); ?>">
```

### ⚫ XSS — `inc/user/lp-user-functions.php:1332` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/user/lp-user-functions.php
+++ b/inc/user/lp-user-functions.php
@@ -1332 +1332 @@
+					// FIX: esc_html( $_POST['reg_last_name'] )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( wp_unslash( $_POST['reg_last_name'] ?? '' ) ); ?>">
```

### ⚫ XSS — `inc/user/lp-user-functions.php:1345` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/user/lp-user-functions.php
+++ b/inc/user/lp-user-functions.php
@@ -1345 +1345 @@
+					// FIX: esc_html( $_POST['reg_display_name'] )   /* or esc_attr / wp_kses_post depending on context */
 					value="<?php echo esc_attr( wp_unslash( $_POST['reg_display_name'] ?? '' ) ); ?>">
```

### ⚫ XSS — `templates/checkout/account-register.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/checkout/account-register.php
+++ b/templates/checkout/account-register.php
@@ -25 +25 @@
+			// FIX: esc_html( $_POST['reg_email'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id ="reg_email" name="reg_email" type="text" placeholder="<?php esc_attr_e( 'Email', 'learnpress' ); ?>" autocomplete="email" value="<?php echo esc_attr( LP_Helper::sanitize_params_submitted( $_POST['reg_email'] ?? '' ) ); ?>">
```

### ⚫ XSS — `templates/checkout/account-register.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/checkout/account-register.php
+++ b/templates/checkout/account-register.php
@@ -29 +29 @@
+			// FIX: esc_html( $_POST['reg_username'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input id ="reg_username" name="reg_username" type="text" placeholder="<?php esc_attr_e( 'Username', 'learnpress' ); ?>" autocomplete="username" value="<?php echo esc_attr( LP_Helper::sanitize_params_submitted( $_POST['reg_username'] ?? '' ) ); ?>">
```

### ⚫ XSS — `templates/checkout/order-received.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/checkout/order-received.php
+++ b/templates/checkout/order-received.php
@@ -73 +73 @@
+					// FIX: esc_html( $_GET['key'] )   /* or esc_attr / wp_kses_post depending on context */
 					<?php echo esc_html( $_GET['key'] ); ?>
```

### ⚫ XSS — `templates/courses-top-bar.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/courses-top-bar.php
+++ b/templates/courses-top-bar.php
@@ -20 +20 @@
+		// FIX: esc_html( $_GET['taxonomy'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="taxonomy" value="<?php echo esc_attr( get_queried_object()->taxonomy ?? $_GET['taxonomy'] ?? '' ); ?>">
```

### ⚫ XSS — `templates/courses-top-bar.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/courses-top-bar.php
+++ b/templates/courses-top-bar.php
@@ -21 +21 @@
+		// FIX: esc_html( $_GET['term_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="term_id" value="<?php echo esc_attr( get_queried_object()->term_id ?? $_GET['term_id'] ?? '' ); ?>">
```

### ⚫ XSS — `templates/courses-top-bar.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/courses-top-bar.php
+++ b/templates/courses-top-bar.php
@@ -22 +22 @@
+		// FIX: esc_html( $_GET['term'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="term" value="<?php echo esc_attr( get_queried_object()->slug ?? $_GET['term'] ?? '' ); ?>">
```

### ⚫ XSS — `templates/global/form-register.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/global/form-register.php
+++ b/templates/global/form-register.php
@@ -33 +33 @@
+				// FIX: esc_html( $_POST['reg_email'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input id ="reg_email" name="reg_email" type="text" placeholder="<?php esc_attr_e( 'Email', 'learnpress' ); ?>" autocomplete="email" value="<?php echo esc_attr( LP_Helper::sanitize_params_submitted( $_POST['reg_email'] ?? '' ) ); ?>">
```

### ⚫ XSS — `templates/global/form-register.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/global/form-register.php
+++ b/templates/global/form-register.php
@@ -37 +37 @@
+				// FIX: esc_html( $_POST['reg_username'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input id ="reg_username" name="reg_username" type="text" placeholder="<?php esc_attr_e( 'Username', 'learnpress' ); ?>" autocomplete="username" value="<?php echo esc_attr( LP_Helper::sanitize_params_submitted( $_POST['reg_username'] ?? '' ) ); ?>">
```

---

```
======================================
Round Summary

Target:          learnpress
Version:         4.4.3
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      21  FalsePositives(x-verified): 20
Root Cause:      echo '<span class="selected-filter">' . $total . '</span>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
