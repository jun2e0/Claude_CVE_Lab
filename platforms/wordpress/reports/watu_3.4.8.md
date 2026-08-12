# Vulnerability Scan Report — `watu` v3.4.8

- Generated: 2026-08-12 00:42:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e083c7768174db685d91dc0476e98bfcbb972ab6a12b3de0e2bd46cca883987f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 6 |
| 🟡 likely_true_positive_semgrep | 7 |
| 🔶 axis_review | 48 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 15 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 29 |
| ⚫ likely_false_positive | 45 |

## Findings (candidates / confirmed)

### 🟠 XSS — `controllers/exam.php:8` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/controllers/exam.php
+++ b/controllers/exam.php
@@ -8 +8 @@
+	// FIX: esc_html( $_REQUEST['message'] )   /* or esc_attr / wp_kses_post depending on context */
 	if( isset($_REQUEST['message']) && $_REQUEST['message'] == 'updated') print '<div id="message" class="updated fade"><p>' . __('Test updated', 'watu') . '</p></div>';
```

### 🟠 XSS — `controllers/exam.php:9` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/controllers/exam.php
+++ b/controllers/exam.php
@@ -9 +9 @@
+	// FIX: esc_html( $_REQUEST['message'] )   /* or esc_attr / wp_kses_post depending on context */
 	if(isset($_REQUEST['message']) && $_REQUEST['message'] == 'fail') print '<div id="message" class="updated error"><p>' . __('Error occured', 'watu') . '</p></div>';
```

### 🟠 XSS — `controllers/exam.php:12` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/controllers/exam.php
+++ b/controllers/exam.php
@@ -12 +12 @@
+		// FIX: esc_html( $_REQUEST['grade'] )   /* or esc_attr / wp_kses_post depending on context */
 		print '<div id="message" class="updated fade"><p>' . $_REQUEST['grade']. '</p></div>';
```

### 🟠 XSS — `controllers/social-sharing.php:135` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/social-sharing.php
+++ b/controllers/social-sharing.php
@@ -135 +135 @@
+		// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="#" title="<?php _e('Share your results on Facebook', 'watu');?>" onclick="Watu.FBShare('<?php echo get_permalink($_POST['post_id'])?>',encodeURIComponent('<?php echo addslashes($linkedin_title)?>'), encodeURIComponent('<?php echo strip_tags(str_replace(array("\r", "\n"), " ", $linkedin_msg));?>'), '<?php echo $picture_str?>');return false;"><img src="<?php echo $facebook_button;?>"></a>&nbsp;
```

### 🟠 XSS — `controllers/social-sharing.php:140` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/controllers/social-sharing.php
+++ b/controllers/social-sharing.php
@@ -140 +140 @@
+		 // FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		 <a href="https://twitter.com/share" class="twitter-share-button watu-twitter-share-button" data-url="<?php echo get_permalink($_POST['post_id'])?>" data-via="<?php echo $twitter_options['via']?>" data-hashtags="<?php echo $twitter_options['hashtag']?>" data-text="<?php echo htmlentities($tweet)?>" <?php if(empty($twitter_options['show_count'])):?>data-count="none"<?php endif;?>><?php echo $twitter_button?></a>
```

### 🟠 XSS — `controllers/social-sharing.php:143` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/social-sharing.php
+++ b/controllers/social-sharing.php
@@ -143 +143 @@
-			<a href="http://twitter.com/share?url=<?php echo get_permalink($_POST['post_id'])?>;text=<?php echo urlencode($tweet)?>;size=l&amp;count=none&hashtags=<?php echo $twitter_options['hashtag']?>&via=<?php echo $twitter_options['via']?>&url=<?php echo get_permalink($_POST['post_id'])?>" target="_blank">		
+			// FIX: esc_html( $_POST['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
+			<a href="http://twitter.com/share?url=<?php echo get_permalink($_POST['post_id'])?>;text=<?php echo urlencode($tweet)?>;size=l&amp;count=none&hashtags=<?php echo $twitter_options['hashtag']?>&via=<?php echo $twitter_options['via']?>&url=<?php echo get_permalink($_POST['post_id'])?>" target="_blank">
```

### 🟡 SQLI — `controllers/exam.php:52` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/exam.php
+++ b/controllers/exam.php
@@ -52 +52 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $exams )   /* never interpolate raw */
 $exams = $wpdb->get_results("SELECT SQL_CALC_FOUND_ROWS Q.ID,Q.name,Q.added_on,
```

### 🟡 DESERIALIZE — `controllers/exam.php:210` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/exam.php
+++ b/controllers/exam.php
@@ -210 +210 @@
+// FIX: json_decode($advanced_settings) OR unserialize($advanced_settings, ['allowed_classes' => false])
 $advanced_settings = unserialize(stripslashes($dquiz->advanced_settings));
```

### 🟡 DESERIALIZE — `controllers/grades.php:44` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/grades.php
+++ b/controllers/grades.php
@@ -44 +44 @@
+// FIX: json_decode($advanced_settings) OR unserialize($advanced_settings, ['allowed_classes' => false])
 $advanced_settings = unserialize(stripslashes($quiz->advanced_settings));
```

### 🟡 SQLI — `controllers/questions.php:173` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/questions.php
+++ b/controllers/questions.php
@@ -173 +173 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $all_question )   /* never interpolate raw */
 $all_question = $wpdb->get_results("SELECT SQL_CALC_FOUND_ROWS Q.ID,Q.question, Q.answer_type as answer_type,
```

### 🟡 DESERIALIZE — `controllers/show_exam.php:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/show_exam.php
+++ b/controllers/show_exam.php
@@ -41 +41 @@
+// FIX: json_decode($advanced_settings) OR unserialize($advanced_settings, ['allowed_classes' => false])
 $advanced_settings = unserialize(stripslashes($exam->advanced_settings ?? ''));
```

### 🟡 XSS — `controllers/show_exam.php:340` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/show_exam.php
+++ b/controllers/show_exam.php
@@ -340 +340 @@
+// FIX: esc_html( $final_output )   /* or esc_attr / wp_kses_post depending on context */
 else echo $final_output;
```

### 🟡 SQLI — `options.php:69` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -69 +69 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("UPDATE ".WATU_EXAMS." SET no_ajax=1 WHERE ID IN (".$id_sql.")");
```

### 🟢 XSS — `controllers/exam.php:177` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/exam.php
+++ b/controllers/exam.php
@@ -177 +177 @@
+// FIX: esc_html( $wp_redirect )   /* or esc_attr / wp_kses_post depending on context */
 echo "<meta http-equiv='refresh' content='0;url=$wp_redirect' />";
```

### 🟢 OPTIONS_WRITE — `controllers/social-sharing.php:23` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/controllers/social-sharing.php
+++ b/controllers/social-sharing.php
@@ -23 +23 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('watuproshare_twitter', $twitter_options, false);
```

### 🟢 XSS — `lib/functions.php:41` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/functions.php
+++ b/lib/functions.php
@@ -41 +41 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 echo "<meta http-equiv='refresh' content='0;url=$url' />";
```

### 🔵 LFI — `controllers/questions.php:230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/questions.php
+++ b/controllers/questions.php
@@ -230 +230 @@
+		// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 		$content = file_get_contents($_FILES['csv']['tmp_name']);
```

### 🔵 LFI — `controllers/questions.php:238` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/questions.php
+++ b/controllers/questions.php
@@ -238 +238 @@
+		// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 		if (($handle = fopen($_FILES['csv']['tmp_name'], "r")) !== FALSE) {
```

### 🔵 OPTIONS_WRITE — `options.php:28` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -28 +28 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option( "watu_delete_db", $delete_db, false );
```

### 🔵 OPTIONS_WRITE — `options.php:29` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -29 +29 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('watu_delete_db_confirm', $delete_db_confirm, false);
```

### 🔵 OPTIONS_WRITE — `options.php:30` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -30 +30 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('watu_answer_type', $answer_type, false);
```

### 🔵 OPTIONS_WRITE — `options.php:31` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -31 +31 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('watu_use_the_content', $use_the_content);
```

### 🔵 OPTIONS_WRITE — `options.php:32` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -32 +32 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('watu_text_captcha', wp_kses_post($_POST['text_captcha']), false);
```

### 🔵 OPTIONS_WRITE — `options.php:33` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -33 +33 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('watu_debug_mode', $debug_mode, false);
```

### 🔵 OPTIONS_WRITE — `options.php:34` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -34 +34 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('watu_admin_email', $admin_email, false);
```

### 🔵 OPTIONS_WRITE — `options.php:35` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -35 +35 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('watu_integrate_moolamojo', $integrate_moolamojo, false);
```

### 🔵 OPTIONS_WRITE — `options.php:36` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -36 +36 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('watu_quiz_word', sanitize_text_field($_POST['quiz_word']), false);
```

### 🔵 OPTIONS_WRITE — `options.php:37` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -37 +37 @@
-   update_option('watu_quiz_word_plural', sanitize_text_field($_POST['quiz_word_plural']), false);  
+   // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+   update_option('watu_quiz_word_plural', sanitize_text_field($_POST['quiz_word_plural']), false);
```

### 🔵 OPTIONS_WRITE — `options.php:39` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -39 +39 @@
+   // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
    update_option('watu_csv_quotes', $csv_quotes, false);
```

### 🔵 OPTIONS_WRITE — `options.php:40` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -40 +40 @@
+   // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
    update_option('watu_dont_autoscroll', $dont_autoscroll, false);
```

### 🔵 OPTIONS_WRITE — `options.php:41` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/options.php
+++ b/options.php
@@ -41 +41 @@
-   update_option('watu_no_ajax', $no_ajax, false);		
+   // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
+   update_option('watu_no_ajax', $no_ajax, false);
```

### ⚪ XSS — `controllers/exam.php:235` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/exam.php
+++ b/controllers/exam.php
@@ -235 +235 @@
+        // FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
         printf(__('This %1$s %2$s available between %3$s and %4$s.', 'watu'), WATU_QUIZ_WORD, $time_msg, date_i18n(get_option('date_format').' '.get_option('time_format'), $schedule_from), date_i18n(get_option('date_format').' '.get_option('time_format'), $schedule_to));
```

### ⚪ XSS — `controllers/show_exam.php:141` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/show_exam.php
+++ b/controllers/show_exam.php
@@ -141 +141 @@
-	if(@$_POST['h_app_id'] != '__' . md5('honeyforme' . $exam->ID)) die('WATU_CAPTCHA:::'.__('No answer to the verification question.', 'watu'));	
+	// FIX: esc_html( $_POST['h_app_id'] )   /* or esc_attr / wp_kses_post depending on context */
+	if(@$_POST['h_app_id'] != '__' . md5('honeyforme' . $exam->ID)) die('WATU_CAPTCHA:::'.__('No answer to the verification question.', 'watu'));
```

### ⚪ XSS — `controllers/show_exam.php:151` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/show_exam.php
+++ b/controllers/show_exam.php
@@ -151 +151 @@
-		if(!WatuTextCaptcha :: verify($_POST['watu_text_captcha_question'], $_POST['watu_text_captcha_answer'])) die('WATU_CAPTCHA:::'.__('Wrong answer to the verification question.', 'watu'));	
+		// FIX: esc_html( $_POST['watu_text_captcha_question'] )   /* or esc_attr / wp_kses_post depending on context */
+		if(!WatuTextCaptcha :: verify($_POST['watu_text_captcha_question'], $_POST['watu_text_captcha_answer'])) die('WATU_CAPTCHA:::'.__('Wrong answer to the verification question.', 'watu'));
```

### ⚪ XSS — `views/question-form.html.php:2` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/question-form.html.php
+++ b/views/question-form.html.php
@@ -2 +2 @@
+// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 <h2><?php echo ucfirst($action) . ' '. __("Question", 'watu'); ?></h2>
```

### ⚪ XSS — `views/question-form.html.php:170` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/question-form.html.php
+++ b/views/question-form.html.php
@@ -170 +170 @@
+		// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 		<textarea name="answer[]" class="answer" rows="3" cols="50" id="watuAnswer<?php echo $i?>"><?php if($action == 'edit' or !empty($_GET['question'])) echo stripslashes($all_answers[$i-1]->answer ?? ''); ?></textarea>
```

### ⚪ XSS — `views/question-form.html.php:173` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/question-form.html.php
+++ b/views/question-form.html.php
@@ -173 +173 @@
+		// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 		<label style="margin-left:10px"><?php _e('Points:', 'watu')?> <input type="text" class="numeric" size="4" name="point[]" value="<?php if($action == 'edit' or !empty($_GET['question'])) echo stripslashes($all_answers[$i-1]->point ?? ''); ?>"></label>
```

### ⚪ XSS — `views/question-form.html.php:199` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/question-form.html.php
+++ b/views/question-form.html.php
@@ -199 +199 @@
+// FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="action" value="<?php echo $action ?>" />
```

### ⚪ XSS — `views/questions.html.php:32` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -32 +32 @@
+			// FIX: esc_html( $_GET['filter_answer_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="radio" <?php if(!empty($_GET['filter_answer_type']) and $_GET['filter_answer_type'] == 'radio') echo 'selected'?>><?php _e('Single choice', 'watu');?></option>
```

### ⚪ XSS — `views/questions.html.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -33 +33 @@
+			// FIX: esc_html( $_GET['filter_answer_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="textarea" <?php if(!empty($_GET['filter_answer_type']) and $_GET['filter_answer_type'] == 'textarea') echo 'selected'?>><?php _e('Open end (essay)', 'watu');?></option>
```

### ⚪ XSS — `views/questions.html.php:34` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -34 +34 @@
+			// FIX: esc_html( $_GET['filter_answer_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="checkbox" <?php if(!empty($_GET['filter_answer_type']) and $_GET['filter_answer_type'] == 'checkbox') echo 'selected'?>><?php _e('Multiple choice', 'watu');?></option>
```

### ⚪ XSS — `views/questions.html.php:42` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -42 +42 @@
+				// FIX: esc_html( $cat )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo $cat->ID;?>" <?php if(!empty($_GET['filter_cat']) and $_GET['filter_cat'] == $cat->ID) echo 'selected';?>><?php echo stripslashes($cat->name);?></option>
```

### ⚪ XSS — `views/questions.html.php:44` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -44 +44 @@
+			// FIX: esc_html( $_GET['filter_cat'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="-1" <?php if(!empty($_GET['filter_cat']) and $_GET['filter_cat'] == -1) echo 'selected';?>><?php _e('Uncategorized', 'watu');?></option>
```

### ⚪ XSS — `views/questions.html.php:96` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -96 +96 @@
+				// FIX: esc_html( $_POST['filter_cat_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<div style='float:left;<?php if(!empty($_POST['filter_cat_id'])) echo 'display:none;'?>'>
```

### ⚪ XSS — `views/takings.php:27` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -27 +27 @@
+			// FIX: esc_html( $_GET['dnf'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="equals" <?php if(empty($_GET['dnf']) or $_GET['dnf']=='equals') echo "selected"?>><?php _e('Equals', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -28 +28 @@
+			// FIX: esc_html( $_GET['dnf'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="starts" <?php if(!empty($_GET['dnf']) and $_GET['dnf']=='starts') echo "selected"?>><?php _e('Starts with', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:29` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -29 +29 @@
+			// FIX: esc_html( $_GET['dnf'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="ends" <?php if(!empty($_GET['dnf']) and $_GET['dnf']=='ends') echo "selected"?>><?php _e('Ends with', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:30` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -30 +30 @@
+			// FIX: esc_html( $_GET['dnf'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="contains" <?php if(!empty($_GET['dnf']) and $_GET['dnf']=='contains') echo "selected"?>><?php _e('Contains', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -33 +33 @@
+			// FIX: esc_html( $_GET['emailf'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="equals" <?php if(empty($_GET['emailf']) or $_GET['emailf']=='equals') echo "selected"?>><?php _e('Equals', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:34` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -34 +34 @@
+			// FIX: esc_html( $_GET['emailf'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="starts" <?php if(!empty($_GET['emailf']) and $_GET['emailf']=='starts') echo "selected"?>><?php _e('Starts with', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:35` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -35 +35 @@
+			// FIX: esc_html( $_GET['emailf'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="ends" <?php if(!empty($_GET['emailf']) and $_GET['emailf']=='ends') echo "selected"?>><?php _e('Ends with', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:36` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -36 +36 @@
+			// FIX: esc_html( $_GET['emailf'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="contains" <?php if(!empty($_GET['emailf']) and $_GET['emailf']=='contains') echo "selected"?>><?php _e('Contains', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:39` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -39 +39 @@
+			// FIX: esc_html( $_GET['datef'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="equals" <?php if(empty($_GET['datef']) or $_GET['datef']=='equals') echo "selected"?>><?php _e('Equals', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:40` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -40 +40 @@
+			// FIX: esc_html( $_GET['datef'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="before" <?php if(!empty($_GET['datef']) and $_GET['datef']=='before') echo "selected"?>><?php _e('Is before', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:41` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -41 +41 @@
-			<option value="after" <?php if(!empty($_GET['datef']) and $_GET['datef']=='after') echo "selected"?>><?php _e('Is after', 'watu')?></option>			
+			// FIX: esc_html( $_GET['datef'] )   /* or esc_attr / wp_kses_post depending on context */
+			<option value="after" <?php if(!empty($_GET['datef']) and $_GET['datef']=='after') echo "selected"?>><?php _e('Is after', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:44` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -44 +44 @@
+			// FIX: esc_html( $_GET['pointsf'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="equals" <?php if(empty($_GET['pointsf']) or $_GET['pointsf']=='equals') echo "selected"?>><?php _e('Equal', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:45` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -45 +45 @@
+			// FIX: esc_html( $_GET['pointsf'] )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="less" <?php if(!empty($_GET['pointsf']) and $_GET['pointsf']=='less') echo "selected"?>><?php _e('Are less than', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:46` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -46 +46 @@
-			<option value="more" <?php if(!empty($_GET['pointsf']) and $_GET['pointsf']=='more') echo "selected"?>><?php _e('Are more than', 'watu')?></option>			
+			// FIX: esc_html( $_GET['pointsf'] )   /* or esc_attr / wp_kses_post depending on context */
+			<option value="more" <?php if(!empty($_GET['pointsf']) and $_GET['pointsf']=='more') echo "selected"?>><?php _e('Are more than', 'watu')?></option>
```

### ⚪ XSS — `views/takings.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -52 +52 @@
+					// FIX: esc_html( $grade )   /* or esc_attr / wp_kses_post depending on context */
 					<option value="<?php echo $grade->ID?>" <?php if(!empty($_GET['grade_id']) and $_GET['grade_id'] == $grade->ID) echo 'selected'?>><?php echo stripslashes($grade->gtitle)?></option>
```

### ⚪ XSS — `views/takings.php:60` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -60 +60 @@
+				// FIX: esc_html( $namaste_course )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo $namaste_course->ID?>" <?php if(!empty($_GET['namaste_course_id']) and $_GET['namaste_course_id'] == $namaste_course->ID) echo 'selected'?>><?php echo stripslashes($namaste_course->post_title)?></option>
```

### 🟣 BROKEN_ACCESS_CONTROL — `watu.php:467` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:watu_rated`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax watu_already_rated() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `models/exam.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $all_answers reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `options.php:69` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $id_sql reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `options.php:70` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $id_sql reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `watu.php:206` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `watu.php:219` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `watu.php:232` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `watu.php:245` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `watu.php:259` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `watu.php:307` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `watu.php:335` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sql reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/exam_form.php:51` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=admin_email)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/options.html.php:15` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=watu_debug_mode)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/options.html.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=watu_answer_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/options.html.php:31` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=watu_no_ajax)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/options.html.php:74` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=watu_csv_quotes)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/options.html.php:81` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=watu_use_the_content)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/options.html.php:82` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=watu_integrate_moolamojo)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/options.html.php:83` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=watu_dont_autoscroll)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/options.html.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=watu_delete_db_confirm)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/taking_details.html.php:10` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=date_format)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `controllers/social-sharing.php:135` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=SHORTCODE, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/question-form.html.php:170` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/question-form.html.php:173` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/questions.html.php:32` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/questions.html.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/questions.html.php:34` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/questions.html.php:42` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/questions.html.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/questions.html.php:96` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:27` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:28` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:29` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:30` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:33` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:34` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:36` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:37` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:39` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:40` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:52` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/takings.php:60` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/grades.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `controllers/takings.php:355` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `views/takings.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -37 +37 @@
-		</select> <input type="text" name="email" value="<?php echo sanitize_email($_GET['email'] ?? '')?>"></div>	
+		// FIX: esc_html( $_GET['email'] )   /* or esc_attr / wp_kses_post depending on context */
+		</select> <input type="text" name="email" value="<?php echo sanitize_email($_GET['email'] ?? '')?>"></div>
```

### ⚫ SQLI — `controllers/takings.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/takings.php
+++ b/controllers/takings.php
@@ -44 +44 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query("DELETE FROM ".WATU_TAKINGS." WHERE ID IN (". implode(', ', $ids) .")");
```

### ⚫ SQLI — `controllers/takings.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controllers/takings.php
+++ b/controllers/takings.php
@@ -172 +172 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $takings )   /* never interpolate raw */
 $takings = $wpdb->get_results("SELECT SQL_CALC_FOUND_ROWS tT.*, tU.user_login as user_login, tU.user_email as user_email,
```

### ⚫ SQLI — `controllers/exam.php:188` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/exam.php
+++ b/controllers/exam.php
@@ -188 +188 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $dquiz )   /* never interpolate raw */
 		$dquiz = $wpdb->get_row($wpdb->prepare("SELECT * FROM ".WATU_EXAMS." WHERE ID=%d", intval($_REQUEST['quiz'])));
```

### ⚫ SQLI — `controllers/exam.php:189` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/exam.php
+++ b/controllers/exam.php
@@ -189 +189 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $grades )   /* never interpolate raw */
 		$grades = $wpdb->get_results($wpdb->prepare("SELECT * FROM ".WATU_GRADES." WHERE  exam_id=%d order by ID ", intval($_REQUEST['quiz'])) );
```

### ⚫ SQLI — `controllers/grades.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/grades.php
+++ b/controllers/grades.php
@@ -8 +8 @@
+   // FIX: $wpdb->prepare( "... WHERE col = %s", $quiz )   /* never interpolate raw */
    $quiz = $wpdb->get_row($wpdb->prepare("SELECT ID, name, advanced_settings FROM ".WATU_EXAMS." WHERE ID=%d", intval($_GET['quiz_id'])));
```

### ⚫ SQLI — `controllers/grades.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/grades.php
+++ b/controllers/grades.php
@@ -36 +36 @@
+   	// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
    	$wpdb->query($wpdb->prepare("DELETE FROM ".WATU_GRADES." WHERE ID=%d", intval($_POST['id'])));
```

### ⚫ SQLI — `controllers/questions.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/questions.php
+++ b/controllers/questions.php
@@ -23 +23 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("INSERT INTO ".WATU_QCATS." (name) VALUES (%s) ", sanitize_text_field($_POST['new_cat'])));
```

### ⚫ SQLI — `controllers/questions.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/questions.php
+++ b/controllers/questions.php
@@ -90 +90 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("DELETE FROM ".WATU_ANSWERS." WHERE question_id=%d", intval($_GET['question'])));
```

### ⚫ SQLI — `controllers/questions.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/questions.php
+++ b/controllers/questions.php
@@ -91 +91 @@
-		$wpdb->query($wpdb->prepare("DELETE FROM ".WATU_QUESTIONS." WHERE ID=%d", intval($_GET['question'])));		
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
+		$wpdb->query($wpdb->prepare("DELETE FROM ".WATU_QUESTIONS." WHERE ID=%d", intval($_GET['question'])));
```

### ⚫ SQLI — `controllers/questions.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/questions.php
+++ b/controllers/questions.php
@@ -101 +101 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("DELETE FROM ".WATU_ANSWERS." WHERE question_id IN ($placeholders)", $qids));
```

### ⚫ SQLI — `controllers/questions.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/questions.php
+++ b/controllers/questions.php
@@ -102 +102 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("DELETE FROM ".WATU_QUESTIONS." WHERE ID IN ($placeholders)", $qids));
```

### ⚫ SQLI — `controllers/questions.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/questions.php
+++ b/controllers/questions.php
@@ -120 +120 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query($wpdb->prepare("UPDATE ".WATU_QUESTIONS." SET ID=ID $is_required_sql WHERE ID IN ($placeholders)", array_merge($params, $qids)));
```

### ⚫ SQLI — `controllers/show_exam.php:125` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/show_exam.php
+++ b/controllers/show_exam.php
@@ -125 +125 @@
-$questions = $wpdb->get_results($wpdb->prepare("SELECT * FROM ".WATU_QUESTIONS." 
+// FIX: $wpdb->prepare( "... WHERE col = %s", $questions )   /* never interpolate raw */
+$questions = $wpdb->get_results($wpdb->prepare("SELECT * FROM ".WATU_QUESTIONS."
```

### ⚫ SQLI — `controllers/takings.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/takings.php
+++ b/controllers/takings.php
@@ -26 +26 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $exam )   /* never interpolate raw */
 	$exam = $wpdb->get_row($wpdb->prepare("SELECT * FROM ".WATU_EXAMS." WHERE ID=%d", intval($_GET['exam_id'])));
```

### ⚫ SQLI — `controllers/takings.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controllers/takings.php
+++ b/controllers/takings.php
@@ -31 +31 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query($wpdb->prepare("DELETE FROM ".WATU_TAKINGS." WHERE ID=%d", intval($_GET['id'])));
```

### ⚫ XSS — `views/exam_form.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/exam_form.php
+++ b/views/exam_form.php
@@ -205 +205 @@
+	// FIX: esc_html( $_REQUEST['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="quiz" value="<?php echo empty($_REQUEST['quiz']) ? 0 : intval($_REQUEST['quiz']); ?>" />
```

### ⚫ XSS — `views/exams.html.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/exams.html.php
+++ b/views/exams.html.php
@@ -24 +24 @@
+			// FIX: esc_html( $_GET['title'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php _e('Filter by title (contains):', 'watu')?> <input type="text" name="title" value="<?php echo empty($_GET['title']) ? '' : esc_attr($_GET['title'])?>">
```

### ⚫ XSS — `views/exams.html.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/exams.html.php
+++ b/views/exams.html.php
@@ -25 +25 @@
+			// FIX: esc_html( $_GET['exam_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php _e('ID is:', 'watu')?> <input type="text" name="exam_id" value="<?php echo empty($_GET['exam_id']) ? '' : intval($_GET['exam_id'])?>" size="4">
```

### ⚫ XSS — `views/options.html.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/options.html.php
+++ b/views/options.html.php
@@ -33 +33 @@
+					// FIX: esc_html( $_POST['quiz_word'] )   /* or esc_attr / wp_kses_post depending on context */
 					<p><?php _e('Words used for "quiz/quizzes":', 'watu');?> <input type="text" size="10" name="quiz_word" value="<?php echo esc_attr( empty($_POST['quiz_word']) ? WATU_QUIZ_WORD : $_POST['quiz_word']);?>"> / <input type="text" size="10" name="quiz_word_plural" value="<?php echo esc_attr( empty($_POST['quiz_word_plural']) ? WATU_QUIZ_WORD_PLURAL : $_POST['quiz_word_plural'] );?>"> <?php printf(__('This is not yet fully implemented! You can change any text within the plugin <a href="%s" target="_blank">this way</a>.', 'watu'), 'http://blog.calendarscripts.info/how-to-change-text-in-a-wordpress-plugin/');?></p>
```

### ⚫ XSS — `views/options.html.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/options.html.php
+++ b/views/options.html.php
@@ -33 +33 @@
+					// FIX: esc_html( $_POST['quiz_word'] )   /* or esc_attr / wp_kses_post depending on context */
 					<p><?php _e('Words used for "quiz/quizzes":', 'watu');?> <input type="text" size="10" name="quiz_word" value="<?php echo esc_attr( empty($_POST['quiz_word']) ? WATU_QUIZ_WORD : $_POST['quiz_word']);?>"> / <input type="text" size="10" name="quiz_word_plural" value="<?php echo esc_attr( empty($_POST['quiz_word_plural']) ? WATU_QUIZ_WORD_PLURAL : $_POST['quiz_word_plural'] );?>"> <?php printf(__('This is not yet fully implemented! You can change any text within the plugin <a href="%s" target="_blank">this way</a>.', 'watu'), 'http://blog.calendarscripts.info/how-to-change-text-in-a-wordpress-plugin/');?></p>
```

### ⚫ XSS — `views/question-form.html.php:4` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/question-form.html.php
+++ b/views/question-form.html.php
@@ -4 +4 @@
+// FIX: esc_html( $_GET['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 <p><a href="admin.php?page=watu_questions&quiz=<?php echo intval($_GET['quiz'])?>"><?php _e('Back to questions', 'watu')?></a>
```

### ⚫ XSS — `views/question-form.html.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/question-form.html.php
+++ b/views/question-form.html.php
@@ -104 +104 @@
+// FIX: esc_html( $_GET['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 <form name="post" action="admin.php?page=watu_questions&amp;quiz=<?php echo intval($_GET['quiz']); ?>&amp;action=<?php echo (empty($question->ID) or @$action=='new') ? 'new':'edit'?>" method="post" id="post">
```

### ⚫ XSS — `views/question-form.html.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/question-form.html.php
+++ b/views/question-form.html.php
@@ -196 +196 @@
+// FIX: esc_html( $_REQUEST['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="quiz" value="<?php echo intval($_REQUEST['quiz'])?>" />
```

### ⚫ XSS — `views/question-form.html.php:197` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/question-form.html.php
+++ b/views/question-form.html.php
@@ -197 +197 @@
+// FIX: esc_html( $_REQUEST['question'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="question" value="<?php echo absint($_REQUEST['question'] ?? 0)?>" />
```

### ⚫ XSS — `views/question-form.html.php:208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/question-form.html.php
+++ b/views/question-form.html.php
@@ -208 +208 @@
+// FIX: esc_html( $_REQUEST['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 <a href="admin.php?page=watu_questions&amp;quiz=<?php echo intval($_REQUEST['quiz'])?>"><?php _e("Go to Questions Page", 'watu') ?></a>
```

### ⚫ XSS — `views/questions.html.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -15 +15 @@
-		&nbsp;|&nbsp; <a href="admin.php?page=watu_exam&quiz=<?php echo intval($_GET['quiz'])?>&action=edit"><?php printf(__('Edit this %s', 'watu'), WATU_QUIZ_WORD)?></a> 
+		// FIX: esc_html( $_GET['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
+		&nbsp;|&nbsp; <a href="admin.php?page=watu_exam&quiz=<?php echo intval($_GET['quiz'])?>&action=edit"><?php printf(__('Edit this %s', 'watu'), WATU_QUIZ_WORD)?></a>
```

### ⚫ XSS — `views/questions.html.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -15 +15 @@
-		&nbsp;|&nbsp; <a href="admin.php?page=watu_exam&quiz=<?php echo intval($_GET['quiz'])?>&action=edit"><?php printf(__('Edit this %s', 'watu'), WATU_QUIZ_WORD)?></a> 
+		// FIX: esc_html( $_GET['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
+		&nbsp;|&nbsp; <a href="admin.php?page=watu_exam&quiz=<?php echo intval($_GET['quiz'])?>&action=edit"><?php printf(__('Edit this %s', 'watu'), WATU_QUIZ_WORD)?></a>
```

### ⚫ XSS — `views/questions.html.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -16 +16 @@
+		// FIX: esc_html( $_GET['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 		&nbsp;|&nbsp; <a href="admin.php?page=watu_grades&quiz_id=<?php echo intval($_GET['quiz'])?>"><?php _e('Manage Grades / Results', 'watu')?></a>
```

### ⚫ XSS — `views/questions.html.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -17 +17 @@
+		// FIX: esc_html( $_GET['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 		&nbsp;|&nbsp; <a href="admin.php?page=watu_import_questions&quiz_id=<?php echo intval($_GET['quiz'])?>"><?php _e('Import Questions', 'watu');?></a></p>
```

### ⚫ XSS — `views/questions.html.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -24 +24 @@
+		// FIX: esc_html( $_REQUEST['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 		<p style="color:green;"><?php printf(__('To add this %s to your blog, insert the code ', 'watu'), WATU_QUIZ_WORD); ?> <input type="text" readonly size="8" onclick="this.select();" value="[WATU <?php echo intval($_REQUEST['quiz']) ?>]"> <?php _e('into any post or page.', 'watu') ?></p>
```

### ⚫ XSS — `views/questions.html.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -24 +24 @@
+		// FIX: esc_html( $_REQUEST['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 		<p style="color:green;"><?php printf(__('To add this %s to your blog, insert the code ', 'watu'), WATU_QUIZ_WORD); ?> <input type="text" readonly size="8" onclick="this.select();" value="[WATU <?php echo intval($_REQUEST['quiz']) ?>]"> <?php _e('into any post or page.', 'watu') ?></p>
```

### ⚫ XSS — `views/questions.html.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -28 +28 @@
+		// FIX: esc_html( $_GET['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="quiz" value="<?php echo intval($_GET['quiz'])?>">
```

### ⚫ XSS — `views/questions.html.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -48 +48 @@
-		<?php _e('with ID (you can separate multiple IDs with comma):', 'watu')?> <input type="text" name="filter_id" value="<?php echo empty($_GET['filter_id']) ? 0 : intval($_GET['filter_id'])?>" size="6"> 
+		// FIX: esc_html( $_GET['filter_id'] )   /* or esc_attr / wp_kses_post depending on context */
+		<?php _e('with ID (you can separate multiple IDs with comma):', 'watu')?> <input type="text" name="filter_id" value="<?php echo empty($_GET['filter_id']) ? 0 : intval($_GET['filter_id'])?>" size="6">
```

### ⚫ XSS — `views/questions.html.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -50 +50 @@
+		// FIX: esc_html( $_GET['filter_contents'] )   /* or esc_attr / wp_kses_post depending on context */
 		<?php _e('and question contains (phrase):', 'watu');?> <input type="text" name="filter_contents" value="<?php echo empty($_GET['filter_contents']) ? '' : esc_attr($_GET['filter_contents'])?>">
```

### ⚫ XSS — `views/questions.html.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -53 +53 @@
-		<input type="button" class="button" value="<?php _e('Clear filters', 'watu');?>" onclick="window.location='admin.php?page=watu_questions&quiz=<?php echo intval($_GET['quiz'])?>';"></p>	
+		// FIX: esc_html( $_GET['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
+		<input type="button" class="button" value="<?php _e('Clear filters', 'watu');?>" onclick="window.location='admin.php?page=watu_questions&quiz=<?php echo intval($_GET['quiz'])?>';"></p>
```

### ⚫ XSS — `views/questions.html.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -70 +70 @@
+				// FIX: esc_html( $_GET['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 				<th scope="col"><div style="text-align: center;"><a href="admin.php?page=watu_questions&quiz=<?php echo intval($_GET['quiz'])?>&fix_sort_order=1" title="<?php _e('Click here to automatically fix the order of questions.', 'watu')?>">#</a></div></th>
```

### ⚫ XSS — `views/questions.html.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -111 +111 @@
+				// FIX: esc_html( $question )   /* or esc_attr / wp_kses_post depending on context */
 				<td><a href='admin.php?page=watu_question&amp;question=<?php echo $question->ID?>&amp;action=edit&amp;quiz=<?php echo intval($_REQUEST['quiz'])?>' class='edit'><?php _e('Edit', 'watu'); ?></a></td>
```

### ⚫ XSS — `views/questions.html.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -112 +112 @@
+				// FIX: esc_html( $question )   /* or esc_attr / wp_kses_post depending on context */
 				<td><a href="<?php echo wp_nonce_url('admin.php?page=watu_questions&amp;action=delete&amp;question='.$question->ID.'&amp;quiz='.intval($_REQUEST['quiz']), 'watu_questions');?>" class='delete' onclick="return confirm('<?php echo addslashes(__("You are about to delete this question. This will delete the answers to this question. Press 'OK' to delete and 'Cancel' to stop.", 'watu'))?>');"><?php _e('Delete', 'watu')?></a></td>
```

### ⚫ XSS — `views/questions.html.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -127 +127 @@
+		// FIX: esc_html( $_REQUEST['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 		<a href="admin.php?page=watu_question&amp;action=new&amp;quiz=<?php echo intval($_REQUEST['quiz']) ?>"><?php _e('Create New Question', 'watu')?></a>
```

### ⚫ XSS — `views/questions.html.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/questions.html.php
+++ b/views/questions.html.php
@@ -196 +196 @@
+	// FIX: esc_html( $_GET['quiz'] )   /* or esc_attr / wp_kses_post depending on context */
 	data = {"action":'watu_reorder_questions',  'exam_id' : <?php echo intval($_GET['quiz']);?>, 'questions' : questions, 'watu_nonce': watu_i18n.watu_nonce };
```

### ⚫ XSS — `views/takings.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -31 +31 @@
+		// FIX: esc_html( $_GET['dn'] )   /* or esc_attr / wp_kses_post depending on context */
 		</select> <input type="text" name="dn" value="<?php echo esc_attr($_GET['dn'] ?? '')?>"></div>
```

### ⚫ XSS — `views/takings.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -42 +42 @@
+		// FIX: esc_html( $_GET['date'] )   /* or esc_attr / wp_kses_post depending on context */
 		</select> <input type="text" name="date" value="<?php echo esc_attr($_GET['date'] ?? '')?>"> <i>YYYY-MM-DD</i></div>
```

### ⚫ XSS — `views/takings.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -47 +47 @@
+		// FIX: esc_html( $_GET['points'] )   /* or esc_attr / wp_kses_post depending on context */
 		</select> <input type="text" name="points" value="<?php echo absint($_GET['points'] ?? 0)?>"></div>
```

### ⚫ XSS — `views/takings.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/takings.php
+++ b/views/takings.php
@@ -69 +69 @@
+				// FIX: esc_html( $source_url )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_url_raw($source_url->source_url)?>" <?php if(!empty($_GET['source_url']) and $_GET['source_url'] == $source_url->source_url) echo 'selected'?>><?php echo esc_url_raw($source_url->source_url)?></option>
```

---

```
======================================
Round Summary

Target:          watu
Version:         3.4.8
Finding:         xss via print
Status:          likely_true_positive
Candidates:      109  FalsePositives(x-verified): 45
Root Cause:      if( isset($_REQUEST['message']) && $_REQUEST['message'] == 'updated') print '<di
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
