# Vulnerability Scan Report — `mangboard` v2.3.5

- Generated: 2026-08-03 10:42:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `efcd387aff8160347c4a3ebdcb03db1d34c6c2fbcbaa75863624651a550255e5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 10 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 15 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `includes/functions/func.api.php:833` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.api.php
+++ b/includes/functions/func.api.php
@@ -833 +833 @@
+				// FIX: sanitize_file_name( basename( $uploadPath ) ) + base-dir containment check
 				if(file_put_contents($uploadPath.$datePath.$file_name, $file_data)){
```

### 🟠 PATH_TRAVERSAL — `includes/functions/func.api.php:929` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches fwrite with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.api.php
+++ b/includes/functions/func.api.php
@@ -929 +929 @@
+					// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 					fwrite($fp,$fd);
```

### 🟡 LFI — `includes/mb-file.php:97` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/mb-file.php
+++ b/includes/mb-file.php
@@ -97 +97 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 @readfile($file_path);
```

### 🟡 LFI — `includes/mb-file.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/mb-file.php
+++ b/includes/mb-file.php
@@ -101 +101 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle	= @fopen($file_path, "r");
```

### 🟡 XSS — `includes/mb-file.php:105` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/mb-file.php
+++ b/includes/mb-file.php
@@ -105 +105 @@
+// FIX: esc_html( $handle )   /* or esc_attr / wp_kses_post depending on context */
 echo fread($handle, $rate);
```

### 🟡 XSS — `includes/mb-uploader.php:38` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/mb-uploader.php
+++ b/includes/mb-uploader.php
@@ -38 +38 @@
+// FIX: esc_html( $file_name )   /* or esc_attr / wp_kses_post depending on context */
 echo "NOTALLOW_".$file_name;
```

### 🟡 XSS — `plugins/store/store_page.php:108` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugins/store/store_page.php
+++ b/plugins/store/store_page.php
@@ -108 +108 @@
+// FIX: esc_html( $response[0] )   /* or esc_attr / wp_kses_post depending on context */
 echo $response[0]['content'];
```

### 🟡 XSS — `plugins/store/store_page.php:190` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugins/store/store_page.php
+++ b/plugins/store/store_page.php
@@ -190 +190 @@
+// FIX: esc_html( $response[0] )   /* or esc_attr / wp_kses_post depending on context */
 echo $response[0]['title'];
```

### 🟡 XSS — `plugins/store/store_page.php:195` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugins/store/store_page.php
+++ b/plugins/store/store_page.php
@@ -195 +195 @@
+// FIX: esc_html( $response[0] )   /* or esc_attr / wp_kses_post depending on context */
 echo $response[0]['description'];
```

### 🟡 XSS — `plugins/store/store_page.php:212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugins/store/store_page.php
+++ b/plugins/store/store_page.php
@@ -212 +212 @@
+// FIX: esc_html( $data_array[$i] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<button onclick="mbw_set_store_category(\''.esc_js($data_array[$i]).'\');return false;" class="'.esc_attr($tab_menu_class).'" title="'.esc_attr($label_array[$i]).'" type="button"><span>'.$label_array[$i].'</span></button>';
```

### 🟡 XSS — `plugins/store/store_page.php:220` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugins/store/store_page.php
+++ b/plugins/store/store_page.php
@@ -220 +220 @@
+// FIX: esc_html( $response[0] )   /* or esc_attr / wp_kses_post depending on context */
 echo $response[0]['banner'];
```

### 🟡 XSS — `plugins/store/store_page.php:294` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugins/store/store_page.php
+++ b/plugins/store/store_page.php
@@ -294 +294 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟢 FILE_UPLOAD — `includes/functions/func.api.php:700` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.api.php
+++ b/includes/functions/func.api.php
@@ -700 +700 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if(move_uploaded_file($file_tmp, $uploadPath.$datePath.$file_name)){
```

### 🟢 FILE_UPLOAD — `includes/functions/func.api.php:764` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.api.php
+++ b/includes/functions/func.api.php
@@ -764 +764 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if(move_uploaded_file($file_tmp, $uploadPath.$datePath.$file_name)){
```

### 🟢 LFI — `includes/functions/func.api.php:928` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.api.php
+++ b/includes/functions/func.api.php
@@ -928 +928 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp		= fopen($uploadPath.$datePath.$file_name,"w");
```

### 🟢 HEADER_INJECTION — `includes/functions/func.store.php:548` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $name)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.store.php
+++ b/includes/functions/func.store.php
@@ -548 +548 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 @setcookie($name, $value, $expire, $path, $domain, $secure, $httponly);
```

### 🟢 HEADER_INJECTION — `includes/functions/func.store.php:554` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $name)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.store.php
+++ b/includes/functions/func.store.php
@@ -554 +554 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 @setcookie($name, $value, $cookie_options);
```

### 🔵 OPTIONS_WRITE — `includes/admin/dashboard.php:28` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/dashboard.php
+++ b/includes/admin/dashboard.php
@@ -28 +28 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option("mb_locale",$mb_lang);
```

### 🔵 OPTIONS_WRITE — `includes/admin/dashboard.php:34` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (auth, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/dashboard.php
+++ b/includes/admin/dashboard.php
@@ -34 +34 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option("mb_admin_locale",$mb_admin_lang, false);
```

### ⚪ OPEN_REDIRECT — `includes/mb-file.php:126` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mb-file.php
+++ b/includes/mb-file.php
@@ -126 +126 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $upload_url, home_url() ) )
 					header('Location: '. $upload_url.$path);
```

### ⚪ HEADER_INJECTION — `includes/mb-file.php:126` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mb-file.php
+++ b/includes/mb-file.php
@@ -126 +126 @@
+					// FIX: strip CR/LF and sanitize before header( $upload_url )
 					header('Location: '. $upload_url.$path);
```

### ⚪ OPEN_REDIRECT — `includes/mb-file.php:128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mb-file.php
+++ b/includes/mb-file.php
@@ -128 +128 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $upload_path, home_url() ) )
 					header('Location: '. $upload_path.$path);
```

### ⚪ HEADER_INJECTION — `includes/mb-file.php:128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mb-file.php
+++ b/includes/mb-file.php
@@ -128 +128 @@
+					// FIX: strip CR/LF and sanitize before header( $upload_path )
 					header('Location: '. $upload_path.$path);
```

### ⚪ HEADER_INJECTION — `includes/mb-options.php:6` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mb-options.php
+++ b/includes/mb-options.php
@@ -6 +6 @@
+		// FIX: strip CR/LF and sanitize before header( $mb_locale )
 		@setcookie("mb_locale", $mb_locale, ['expires'=>0,'path'=>"/",'domain'=>"",'secure'=>is_ssl(),'httponly'=>true]);
```

### ⚪ HEADER_INJECTION — `includes/mb-options.php:8` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mb-options.php
+++ b/includes/mb-options.php
@@ -8 +8 @@
+		// FIX: strip CR/LF and sanitize before header( $mb_locale )
 		@setcookie("mb_locale", $mb_locale, 0, "/", "", is_ssl(), true);
```

### ⚪ OPEN_REDIRECT — `includes/mb-uploader.php:80` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mb-uploader.php
+++ b/includes/mb-uploader.php
@@ -80 +80 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 				header('Location: '. $url);
```

### ⚪ HEADER_INJECTION — `includes/mb-uploader.php:80` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/mb-uploader.php
+++ b/includes/mb-uploader.php
@@ -80 +80 @@
+				// FIX: strip CR/LF and sanitize before header( $url )
 				header('Location: '. $url);
```

## Cross-verified false positives

### ⚫ LFI — `includes/functions/func.api.php:795` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.api.php
+++ b/includes/functions/func.api.php
@@ -795 +795 @@
+				// FIX: use an allowlist; validate_file($file_data) and restrict to a known base dir
 				$file_data					= file_get_contents('php://input');
```

### ⚫ SQLI — `api/mb-board.php:349` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/api/mb-board.php
+++ b/api/mb-board.php
@@ -349 +349 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $file_data )   /* never interpolate raw */
 		$file_data			= $mdb->get_row($mdb->prepare("select ".$mb_fields["files"]["fn_file_path"]." from `".$mb_admin_tables["files"]."` where ".$mb_fields["files"]["fn_pid"]."=%d and ".$mb_fields["files"]["fn_file_name"]."=%s limit 1", $file_pid, $file_name),ARRAY_A);
```

### ⚫ SQLI — `api/mb-board.php:486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/api/mb-board.php
+++ b/api/mb-board.php
@@ -486 +486 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $image_path )   /* never interpolate raw */
 						$image_path	= $mdb->get_var($mdb->prepare("select ".$mb_fields["files"]["fn_file_path"]." from `".$mb_admin_tables["files"]."` where ".$mb_fields["files"]["fn_board_pid"]."=%d and ".$mb_fields["files"]["fn_table_name"]."=%s and ".$mb_fields["files"]["fn_file_name"]."=%s", $board_pid,$mb_board_table_name,$file_name)." order by ".$mb_fields["files"]["fn_file_sequence"]." desc limit 1;");
```

### ⚫ SQLI — `api/mb-comment.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/api/mb-comment.php
+++ b/api/mb-comment.php
@@ -139 +139 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $image_path )   /* never interpolate raw */
 					$image_path	= $mdb->get_var($mdb->prepare("select ".$mb_fields["files"]["fn_file_path"]." from `".$mb_admin_tables["files"]."` where ".$mb_fields["files"]["fn_board_pid"]."=%d and ".$mb_fields["files"]["fn_table_name"]."=%s and ".$mb_fields["files"]["fn_file_name"]."=%s", $parent_pid,$mb_comment_table_name,$file_name)." order by ".$mb_fields["files"]["fn_pid"]." desc limit 1");
```

### ⚫ SQLI — `includes/class.store.php:1028` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class.store.php
+++ b/includes/class.store.php
@@ -1028 +1028 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $item_user_pid )   /* never interpolate raw */
 				$item_user_pid		= intval($mdb->get_var($mdb->prepare("select ".$mb_fields["select_board"]["fn_user_pid"]." from `%1s` where %1s=%d;",$mb_board_table_name,$mb_fields["select_board"]["fn_pid"],$this->get_param("board_pid"))));
```

### ⚫ SQLI — `includes/functions/func.board.php:566` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.board.php
+++ b/includes/functions/func.board.php
@@ -566 +566 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $name )   /* never interpolate raw */
 				$name	= $mdb->get_var($mdb->prepare("SELECT ".$mb_fields["board_options"]["fn_table_link"]." FROM ".$mb_admin_tables["board_options"]." where ".$mb_fields["board_options"]["fn_board_name2"]."=%s limit 1", $board_name));
```

### ⚫ SQLI — `includes/functions/func.board.php:576` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.board.php
+++ b/includes/functions/func.board.php
@@ -576 +576 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $name )   /* never interpolate raw */
 				$name	= $mdb->get_var($mdb->prepare("SELECT ".$mb_fields["board_options"]["fn_table_link"]." FROM ".$mb_admin_tables["board_options"]." where ".$mb_fields["board_options"]["fn_board_name2"]."=%s limit 1", $board_name));
```

### ⚫ SQLI — `includes/functions/func.board.php:1758` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions/func.board.php
+++ b/includes/functions/func.board.php
@@ -1758 +1758 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $mdb )   /* never interpolate raw */
 							$mdb->query($mdb->prepare("INSERT INTO ".$mb_admin_tables["referers"]." (".implode( ",", $referer_field).") VALUES (%s,%s,%s,%s,%s,%s)",$today,mbw_get_current_time(),$referer_host,$referer_url,$ip,$mb_vars["user_agent"]));
```

### ⚫ XSS — `includes/mb-actions.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mb-actions.php
+++ b/includes/mb-actions.php
@@ -167 +167 @@
+				// FIX: esc_html( $page_url )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<meta property="og:url" content="'.esc_url_raw($page_url).'" />'.PHP_EOL;
```

### ⚫ XSS — `includes/mb-uploader.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mb-uploader.php
+++ b/includes/mb-uploader.php
@@ -70 +70 @@
+					// FIX: esc_html( $file_name )   /* or esc_attr / wp_kses_post depending on context */
 					echo '{"filename":"'.esc_js($file_name).'","uploaded":1,"url":"'.esc_url($url).'"}';
```

### ⚫ XSS — `includes/mb-uploader.php:73` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/mb-uploader.php
+++ b/includes/mb-uploader.php
@@ -73 +73 @@
+					// FIX: esc_html( $funcNum )   /* or esc_attr / wp_kses_post depending on context */
 					echo "<script type='text/javascript'>window.parent.CKEDITOR.tools.callFunction(".esc_js($funcNum).", '".esc_url($url)."', '".esc_js($message)."');</script>";
```

### ⚫ XSS — `plugins/store/store_page.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/plugins/store/store_page.php
+++ b/plugins/store/store_page.php
@@ -94 +94 @@
+		// FIX: esc_html( $category1 )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<script>alert("'.__MM('MSG_INSTALL_PERMISSION_ERROR').'");moveURL("'.admin_url('admin.php').'?page=mbw_store&category="'.rawurlencode($category1).');</script>';
```

### ⚫ XSS — `plugins/store/store_page.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/plugins/store/store_page.php
+++ b/plugins/store/store_page.php
@@ -96 +96 @@
+		// FIX: esc_html( $category1 )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<script>alert("'.__MM('MSG_INSTALL_VERSION_ERROR').'");moveURL("'.admin_url('admin.php').'?page=mbw_store&category="'.rawurlencode($category1).');</script>';
```

### ⚫ XSS — `plugins/store/store_page.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/plugins/store/store_page.php
+++ b/plugins/store/store_page.php
@@ -118 +118 @@
+		// FIX: esc_html( $category1 )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<script>alert("'.__MM('MSG_INSTALL_PERMISSION_ERROR').'");moveURL("'.admin_url('admin.php').'?page=mbw_store&category="'.rawurlencode($category1).');</script>';
```

### ⚫ XSS — `plugins/store/store_page.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/plugins/store/store_page.php
+++ b/plugins/store/store_page.php
@@ -120 +120 @@
+		// FIX: esc_html( $category1 )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<script>alert("'.__MM('MSG_INSTALL_VERSION_ERROR').'");moveURL("'.admin_url('admin.php').'?page=mbw_store&category="'.rawurlencode($category1).');</script>';
```

---

```
======================================
Round Summary

Target:          mangboard
Version:         2.3.5
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive
Candidates:      27  FalsePositives(x-verified): 15
Root Cause:      if(file_put_contents($uploadPath.$datePath.$file_name, $file_data)){
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
