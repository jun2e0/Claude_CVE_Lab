# Vulnerability Scan Report — `powerpress` v11.17.9

- Generated: 2026-09-03 22:55:14Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5332539348aaea8a7c5469d537ec90834b82b0df7b93892061e3602107ee20bb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 13 |
| 🟡 likely_true_positive_semgrep | 17 |
| 🔶 axis_review | 13 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 22 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 33 |
| ⚫ likely_false_positive | 48 |

> Knowledge base has 101 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `powerpress-metamarks.php:67` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpress-metamarks.php
+++ b/powerpress-metamarks.php
@@ -67 +67 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟠 HEADER_INJECTION — `powerpress-network.php:329` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [second-order stored->read]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -329 +329 @@
+            // FIX: strip CR/LF and sanitize before header( $createUrl )
             header('location: ' . $createUrl . 'wp-admin/post.php?post=' . $postID . '&action=edit');
```

### 🟠 OPTIONS_WRITE — `powerpress.php:1338` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $SettingsNew)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/powerpress.php
+++ b/powerpress.php
@@ -1338 +1338 @@
+                                        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                                         update_option('powerpress_bplayer', json_encode($updatedPlayerSettings));
```

### 🟠 XSS — `powerpressadmin-defaults.php:22` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-defaults.php
+++ b/powerpressadmin-defaults.php
@@ -22 +22 @@
+		// FIX: esc_html( $Step )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="pp-step-1<?php echo ($Step >= 0? ' pp-step-active':''); ?>"><h3 class="<?php echo ($Step >= 1? 'pp-step-h-completed':''); ?>"><?php echo __('Fill out the settings on this page', 'powerpress'); ?></h3></li>
```

### 🟠 XSS — `powerpressadmin-defaults.php:24` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-defaults.php
+++ b/powerpressadmin-defaults.php
@@ -24 +24 @@
+		// FIX: esc_html( $Step )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="pp-step-1<?php echo ($Step >= 0? ' pp-step-active':''); ?>"><a href=""><h3 class="<?php echo ($Step >= 1? 'pp-step-h-completed':''); ?>"><?php echo __('Fill out the podcast settings', 'powerpress'); ?></a></h3></li>
```

### 🟠 XSS — `powerpressadmin-defaults.php:26` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-defaults.php
+++ b/powerpressadmin-defaults.php
@@ -26 +26 @@
+		// FIX: esc_html( $Step )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="pp-step-2<?php echo ($Step >= 1? ' pp-step-active':''); ?>">
```

### 🟠 XSS — `powerpressadmin-defaults.php:27` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-defaults.php
+++ b/powerpressadmin-defaults.php
@@ -27 +27 @@
+			// FIX: esc_html( $Step )   /* or esc_attr / wp_kses_post depending on context */
 			<h3 class="<?php echo ($Step >= 2? 'pp-step-h-completed':''); ?>"><a href="<?php echo admin_url( 'post-new.php' ); ?>"><?php echo __('Create a blog post with an episode', 'powerpress'); ?></a></h3>
```

### 🟠 SSRF — `powerpressadmin-mt.php:174` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-mt.php
+++ b/powerpressadmin-mt.php
@@ -174 +174 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( htmlspecialchars($url), array('httpversion' => 1.1) );
```

### 🟠 LFI — `powerpressadmin-rss-import.php:1978` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -1978 +1978 @@
+		// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 		$this->m_content = file_get_contents($_FILES['podcast_feed_file']['tmp_name']);
```

### 🟠 OPTIONS_WRITE — `powerpressadmin.php:2076` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [interprocedural (param $SettingsNew)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -2076 +2076 @@
+                                        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                                         update_option('powerpress_bplayer',  json_encode($updatedPlayerSettings));
```

### 🟠 XSS — `powerpressadmin.php:4447` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -4447 +4447 @@
+// FIX: esc_html( $MediaInfo['length'] )   /* or esc_attr / wp_kses_post depending on context */
 echo "{$MediaInfo['length']}\n";
```

### 🟠 XSS — `powerpressadmin.php:4452` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -4452 +4452 @@
+// FIX: esc_html( $MediaInfo['duration'] )   /* or esc_attr / wp_kses_post depending on context */
 echo powerpress_readable_duration($MediaInfo['duration'], true) . "\n";
```

### 🟠 XSS — `powerpressadmin.php:4458` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -4458 +4458 @@
+// FIX: esc_html( $MediaInfo['warnings'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $MediaInfo['warnings'];
```

### 🟡 SSRF — `powerpressadmin-find-replace.php:69` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -69 +69 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( $new_url, $wp_remote_options );
```

### 🟡 SSRF — `powerpressadmin-find-replace.php:73` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -73 +73 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( $headers['location'], $wp_remote_options );
```

### 🟡 SSRF — `powerpressadmin-find-replace.php:78` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -78 +78 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( $headers['location'], $wp_remote_options );
```

### 🟡 SSRF — `powerpressadmin-find-replace.php:83` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -83 +83 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( $headers['location'], $wp_remote_options );
```

### 🟡 SSRF — `powerpressadmin-find-replace.php:88` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -88 +88 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( $headers['location'], $wp_remote_options );
```

### 🟡 XSS — `powerpressadmin-metabox.php:933` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-metabox.php
+++ b/powerpressadmin-metabox.php
@@ -933 +933 @@
+// FIX: esc_html( $_SERVER['SERVER_NAME'] )   /* or esc_attr / wp_kses_post depending on context */
 placeholder="<?php echo 'https://' . $_SERVER['SERVER_NAME'] . '/wp-content/uploads/' . date('Y') . '/' . date('m') . '/' . 'chapters.json'; ?>"
```

### 🟡 FILE_UPLOAD — `powerpressadmin-metabox.php:1624` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-metabox.php
+++ b/powerpressadmin-metabox.php
@@ -1624 +1624 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $id = media_handle_upload('async-upload', $post_id);
```

### 🟡 SSRF — `powerpressadmin-mt.php:179` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-mt.php
+++ b/powerpressadmin-mt.php
@@ -179 +179 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( $headers['location'], $wp_remote_options );
```

### 🟡 SSRF — `powerpressadmin-mt.php:185` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-mt.php
+++ b/powerpressadmin-mt.php
@@ -185 +185 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( $headers['location'], $wp_remote_options );
```

### 🟡 SSRF — `powerpressadmin-mt.php:191` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-mt.php
+++ b/powerpressadmin-mt.php
@@ -191 +191 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( $headers['location'], $wp_remote_options );
```

### 🟡 SSRF — `powerpressadmin-mt.php:197` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-mt.php
+++ b/powerpressadmin-mt.php
@@ -197 +197 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_head( $headers['location'], $wp_remote_options );
```

### 🟡 LFI — `powerpressadmin.php:3181` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3181 +3181 @@
+// FIX: use an allowlist; validate_file($uploadPath) and restrict to a known base dir
 file_put_contents($uploadPath . "/images/" . $img['new_file_name'], file_get_contents($image_req_url));
```

### 🟡 XSS — `shortcodes/views/program.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/program.php
+++ b/shortcodes/views/program.php
@@ -18 +18 @@
+// FIX: esc_html( $_SERVER['SERVER_NAME'] )   /* or esc_attr / wp_kses_post depending on context */
 echo 'https://' . $_SERVER['SERVER_NAME'] . '/wp-content/plugins/powerpress-directory/js/mediaelement/build/mediaelementplayer.min.css';
```

### 🟡 XSS — `shortcodes/views/program.php:28` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/program.php
+++ b/shortcodes/views/program.php
@@ -28 +28 @@
+// FIX: esc_html( $_SERVER['SERVER_NAME'] )   /* or esc_attr / wp_kses_post depending on context */
 echo 'https://' . $_SERVER['SERVER_NAME'] . '/wp-content/plugins/powerpress-directory/js/mediaelement/build/mediaelement-and-player.js';
```

### 🟡 XSS — `shortcodes/views/program.php:83` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/program.php
+++ b/shortcodes/views/program.php
@@ -83 +83 @@
+// FIX: esc_html( $_SERVER['SERVER_NAME'] )   /* or esc_attr / wp_kses_post depending on context */
 echo 'https://' . $_SERVER['SERVER_NAME'] . '/wp-content/plugins/powerpress-directory/images/ShowPageRedesignPlayButton.png';
```

### 🟡 XSS — `shortcodes/views/results.php:17` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/results.php
+++ b/shortcodes/views/results.php
@@ -17 +17 @@
+// FIX: esc_html( $_SERVER['SERVER_NAME'] )   /* or esc_attr / wp_kses_post depending on context */
 echo 'https://' . $_SERVER['SERVER_NAME'] . '/' . $res->click_url;
```

### 🟡 XSS — `views/onboarding/blubrry_signup.php:83` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signup.php
+++ b/views/onboarding/blubrry_signup.php
@@ -83 +83 @@
+// FIX: esc_html( $publisher_origin )   /* or esc_attr / wp_kses_post depending on context */
 echo '<script>window.location.href = "' . $publisher_origin . $result['session_url'] . '&add_show_uuid=' . $session_uuid . '&add_show_token=' . $result['add_show_token'] . '";</script>';
```

### 🟢 OPTIONS_WRITE — `powerpress-network.php:205` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -205 +205 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 add_option('powerpress_network_map', $map);
```

### 🟢 OPTIONS_WRITE — `powerpress-network.php:285` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -285 +285 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option ('powerpress_network_map', $option);
```

### 🟢 OPTIONS_WRITE — `powerpress-network.php:311` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -311 +311 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('powerpress_network_map', $option);
```

### 🟢 OPTIONS_WRITE — `powerpress-network.php:1073` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -1073 +1073 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('powerpress_network_map', $option);
```

### 🟢 OPTIONS_WRITE — `powerpress.php:1171` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $SettingsNew)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/powerpress.php
+++ b/powerpress.php
@@ -1171 +1171 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($field, $SettingsNew);
```

### 🟢 XSS — `powerpressadmin-metabox.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $EnclosureLength/$EnclosureURL)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-metabox.php
+++ b/powerpressadmin-metabox.php
@@ -138 +138 @@
+// FIX: esc_html( $EnclosureURL )   /* or esc_attr / wp_kses_post depending on context */
 value="<?php echo !empty($EnclosureURL) ? '1' : '0'; ?>" />
```

### 🟢 OPTIONS_WRITE — `powerpressadmin.php:1906` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $SettingsNew)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -1906 +1906 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option($field,  $SettingsNew);
```

### 🟢 LFI — `powerpressadmin.php:5616` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $Settings)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -5616 +5616 @@
+// FIX: use an allowlist; validate_file($Settings['subscribe_no_important_styling']) and restrict to a known base dir
 $Settings['subscribe_no_important_styling'] = 'include';
```

### 🟢 XSS — `views/episode-box.php:266` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/episode-box.php
+++ b/views/episode-box.php
@@ -266 +266 @@
+// FIX: esc_html( $EnclosureURL )   /* or esc_attr / wp_kses_post depending on context */
 if ($EnclosureURL) echo "<div class=\"ep-box-line\"></div>";
```

### 🔵 OPTIONS_WRITE — `powerpress-network.php:444` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -444 +444 @@
+							// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 							update_option('powerpress_network_temp_client', array('temp_client_id' => $result['temp_client_id'], 'temp_client_secret' =>$result['temp_client_secret'], 'state'=>$state ));
```

### 🔵 HEADER_INJECTION — `powerpress-network.php:445` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -445 +445 @@
+							// FIX: strip CR/LF and sanitize before header( $auth )
 							header('location:' . $auth->getApiUrl() . 'oauth2/authorize?response_type=code&client_id=' . $result['temp_client_id'] . '&redirect_uri=' . $createUrl . 'wp-admin/admin.php?page=network-plugin&state='.$state );
```

### 🔵 OPTIONS_WRITE — `powerpress-network.php:473` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -473 +473 @@
+                        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                         update_option('powerpress_network_id', $props['network_id']);
```

### 🔵 OPTIONS_WRITE — `powerpress-network.php:475` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -475 +475 @@
+                            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                             update_option('powerpress_network_title', $props['network_title']);
```

### 🔵 OPTIONS_WRITE — `powerpress-network.php:496` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -496 +496 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option('powerpress_network_id', $networkId);
```

### 🔵 OPTIONS_WRITE — `powerpress-network.php:498` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -498 +498 @@
+							// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 							update_option('powerpress_network_title', $props['network_title']);
```

### 🔵 OPTIONS_WRITE — `powerpress-network.php:634` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -634 +634 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option('powerpress_network_title', $props['network_title']);
```

### 🔵 XSS — `powerpressadmin-jquery.php:1260` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -1260 +1260 @@
+                            // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                             echo "\t<option value=\"$value\"". ($Settings['blubrry_program_keyword']==$value?' selected':''). ">$desc</option>\n";
```

### 🔵 XSS — `powerpressadmin-jquery.php:1266` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -1266 +1266 @@
+                    // FIX: esc_html( $Settings['network_mode'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="checkbox" id="blubrry_network_mode" value="1" name="Settings[network_mode]" <?php echo $Settings['network_mode'] == '1' ? 'checked' : ''; ?> />
```

### 🔵 XSS — `powerpressadmin-jquery.php:2259` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -2259 +2259 @@
+            // FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
             echo $results;
```

### 🔵 XSS — `powerpressadmin-jquery.php:2288` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -2288 +2288 @@
+            // FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
             echo $results;
```

### 🔵 XSS — `powerpressadmin-rss-import.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -234 +234 @@
+                        // FIX: esc_html( $_GET['from'] )   /* or esc_attr / wp_kses_post depending on context */
                         <label><input type="checkbox" name="import_overwrite_program_info" value="1" <?php echo isset($_GET['from']) ? 'checked': '' ?> > <?php echo __('Import program information', 'powerpress'); ?></label>
```

### 🔵 XSS — `powerpressadmin-rss-import.php:237` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -237 +237 @@
+                        // FIX: esc_html( $_GET['from'] )   /* or esc_attr / wp_kses_post depending on context */
                         <label><input type="checkbox" name="import_itunes_image" value="1" <?php echo isset($_GET['from']) ? 'checked': '' ?>> <?php echo __('Import Program artwork', 'powerpress'); ?></label>
```

### 🔵 XSS — `powerpressadmin-rss-import.php:282` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -282 +282 @@
+                                        // FIX: esc_html( $feed_slug )   /* or esc_attr / wp_kses_post depending on context */
                                         echo "\t<option value=\"$feed_slug\">$feed_title ($feed_slug)</option>\n";
```

### 🔵 OPTIONS_WRITE — `powerpressadmin.php:1550` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -1550 +1550 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     update_option('powerpress_' . $_GET['notice'] . '_notice_dismissed', 'true');
```

### 🔵 OPTIONS_WRITE — `powerpressadmin.php:1611` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -1611 +1611 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						delete_option('powerpress_feed_'.$delete_slug); // Delete the actual feed settings
```

### 🔵 XSS — `powerpressadmin.php:3125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3125 +3125 @@
+                             	    // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                              	    $error = __('Error: invalid chapter image filetype ' . $ext . ' ' . $fileName . ' ' . print_r($existingIms, true), 'powerpress');
```

### 🔵 XSS — `powerpressadmin.php:4437` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -4437 +4437 @@
+            // FIX: esc_html( $media_url )   /* or esc_attr / wp_kses_post depending on context */
             echo '<br />'. sprintf('Test: %s', "<a href=\"" . esc_attr($media_url) . "\" target=\"_blank\">" . htmlspecialchars($media_url) . "</a>");
```

### 🔵 OPTIONS_WRITE — `powerpressadmin.php:4753` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -4753 +4753 @@
+	// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 	update_option('powerpress_general', $General);
```

### 🔵 XSS — `shortcodes/views/forms.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -113 +113 @@
+                        // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if (!empty($error) && ($_POST['terms'] ?? '') === 'agree') echo 'checked'; ?> />
```

### 🔵 OPTIONS_WRITE — `views/onboarding/blubrry_signin.php:43` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -43 +43 @@
+                // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                 update_option('powerpress_blubrry_api_redirect_uri', $redirect_uri);
```

### 🔵 XSS — `views/onboarding/blubrry_signin.php:90` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -90 +90 @@
+                        // FIX: esc_html( $auth )   /* or esc_attr / wp_kses_post depending on context */
                         powerpress_page_message_add_error(__('Error issuing client:', 'powerpress') . ' ' . $auth->GetLastError() . $auth->getDebugInfo() . print_r($resultClient, true));
```

### ⚪ XSS — `admin/base.php:26` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -26 +26 @@
+        // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
         <button class="<?php echo $tab == 'programs' ? 'tabActive' : 'tabInactive' ?>" id="programsTab" data-ppn-action="showPPNTab" data-tab="programs">Shows</button>
```

### ⚪ XSS — `admin/base.php:27` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -27 +27 @@
+        // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
         <button class="<?php echo $tab == 'groups' ? 'tabActive' : 'tabInactive' ?>" id="groupsTab" data-ppn-action="showPPNTab" data-tab="groups">Groups</button>
```

### ⚪ XSS — `admin/base.php:28` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -28 +28 @@
+        // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
         <button class="<?php echo $tab == 'requests' ? 'tabActive' : 'tabInactive' ?>" id="requestsTab" data-ppn-action="showPPNTab" data-tab="requests">Requests</button>
```

### ⚪ XSS — `admin/base.php:29` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -29 +29 @@
+        // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
         <button class="<?php echo $tab == 'manage' ? 'tabActive' : 'tabInactive' ?>" id="manageTab" data-ppn-action="showPPNTab" data-tab="manage">Manage</button>
```

### ⚪ XSS — `admin/base.php:32` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -32 +32 @@
+    // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
     <div class="tabContent" style="<?php echo $tab == 'programs' ? 'display:block' : 'display:none' ?>" id="programs">
```

### ⚪ XSS — `admin/base.php:35` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -35 +35 @@
+    // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
     <div class="tabContent" style="<?php echo $tab == 'groups' ? 'display:block' : 'display:none' ?>" id="groups">
```

### ⚪ XSS — `admin/base.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -38 +38 @@
+    // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
     <div class="tabContent" style="<?php echo $tab == 'requests' ? 'display:block' : 'display:none' ?>" id="requests">
```

### ⚪ XSS — `admin/base.php:41` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/base.php
+++ b/admin/base.php
@@ -41 +41 @@
+    // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
     <div class="tabContent" style="<?php echo $tab == 'manage' ? 'display:block' : 'display:none' ?>" id="manage">
```

### ⚪ OPTIONS_WRITE — `powerpress-network.php:863` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -863 +863 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('powerpress_network', $result);
```

### ⚪ OPTIONS_WRITE — `powerpress-network.php:896` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -896 +896 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('powerpress_network', $result);
```

### ⚪ XSS — `powerpress-network.php:919` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -919 +919 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('networks.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:926` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -926 +926 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('base.php', $props, $networkInfo, $accountInfo, $shows_html, $groups_html, $requests_html, [], $manage_html);
```

### ⚪ XSS — `powerpress-network.php:929` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -929 +929 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('programs.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:932` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -932 +932 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('lists.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:935` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -935 +935 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('applications.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:939` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -939 +939 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('managelist.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:942` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -942 +942 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('manageprogram.php', $props, $networkInfo, $accountInfo);
```

### ⚪ XSS — `powerpress-network.php:945` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -945 +945 @@
+                // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
                 echo $this->getHTML('signin.php', $props, $networkInfo, $accountInfo);
```

### ⚪ OPTIONS_WRITE — `powerpress-network.php:1124` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpress-network.php
+++ b/powerpress-network.php
@@ -1124 +1124 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         delete_option("ppn-cache n-{$networkId}");
```

### ⚪ XSS — `powerpressadmin-basic.php:942` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-basic.php
+++ b/powerpressadmin-basic.php
@@ -942 +942 @@
+            // FIX: esc_html( $feed_slug )   /* or esc_attr / wp_kses_post depending on context */
             initValueRecipientManager( '<?php echo $feed_slug; ?>');
```

### ⚪ XSS — `powerpressadmin-basic.php:1537` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-basic.php
+++ b/powerpressadmin-basic.php
@@ -1537 +1537 @@
+            // FIX: esc_html( $feed_slug )   /* or esc_attr / wp_kses_post depending on context */
             initLocationManager('<?php echo $feed_slug; ?>');
```

### ⚪ XSS — `powerpressadmin-basic.php:1538` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-basic.php
+++ b/powerpressadmin-basic.php
@@ -1538 +1538 @@
+            // FIX: esc_html( $feed_slug )   /* or esc_attr / wp_kses_post depending on context */
             initCreditsManager( '<?php echo $feed_slug; ?>');
```

### ⚪ XSS — `powerpressadmin-find-replace.php:233` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -233 +233 @@
+                // FIX: esc_html( $FindReplace['step'] )   /* or esc_attr / wp_kses_post depending on context */
                 <h3><?php echo ($FindReplace['step'] == 2 ? __('Preview Changes', 'powerpress') : __('Change Results', 'powerpress')); ?></h3>
```

### ⚪ XSS — `powerpressadmin-find-replace.php:282` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -282 +282 @@
+                // FIX: esc_html( $FindReplace['verify'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input style="margin: 40px 10px 0 20px;" type="checkbox" name="FindReplace[verify]" value="1" <?php if(!empty($FindReplace['verify'])) echo 'checked'; ?> onchange="return VerifyCheck(this)"/>
```

### ⚪ XSS — `powerpressadmin-jquery.php:358` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -358 +358 @@
+        // FIX: esc_html( $Settings['blubrry_program_keyword'] )   /* or esc_attr / wp_kses_post depending on context */
         : '<?php echo $Settings['blubrry_program_keyword']; ?>';     // default mode
```

### ⚪ XSS — `powerpressadmin-jquery.php:477` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -477 +477 @@
+            // FIX: esc_html( $Settings['blubrry_program_keyword'] )   /* or esc_attr / wp_kses_post depending on context */
             ?? '<?php echo $Settings['blubrry_program_keyword']; ?>');     // default mode
```

### ⚪ XSS — `powerpressadmin-jquery.php:580` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -580 +580 @@
+                        // FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
                         echo "\t<option value=\"$value\"" . ($blubrryProgramKeyword == $value ? ' selected' : '') . ">$desc</option>\n";
```

### ⚪ XSS — `powerpressadmin-jquery.php:583` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -583 +583 @@
+                // FIX: esc_html( $blubrryProgramKeyword )   /* or esc_attr / wp_kses_post depending on context */
                 <span <?php echo $blubrryProgramKeyword == '!selectPodcast' ? 'style="visibility: hidden;"' : null ?>>
```

### ⚪ XSS — `powerpressadmin-jquery.php:642` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -642 +642 @@
+                        // FIX: esc_html( $alt_enclosure_query_string )   /* or esc_attr / wp_kses_post depending on context */
                         href="<?php echo admin_url() . wp_nonce_url("admin.php?action=powerpress-jquery-upload$alt_enclosure_query_string", 'powerpress-jquery-upload'); ?>&blubrryProgramKeyword=<?php echo $blubrryProgramKeyword ?>&podcast-feed=<?php echo $FeedSlug; ?>&keepThis=true&TB_iframe=true&height=460&width=530&modal=false"
```

### ⚪ XSS — `powerpressadmin-jquery.php:651` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -651 +651 @@
+                        // FIX: esc_html( $results['error'] )   /* or esc_attr / wp_kses_post depending on context */
                         echo '<p class="error">' . $results['error'] . '</p>';
```

### ⚪ XSS — `powerpressadmin-jquery.php:732` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -732 +732 @@
+                            // FIX: esc_html( $alt_enclosure_query_string )   /* or esc_attr / wp_kses_post depending on context */
                             href="<?php echo admin_url() . wp_nonce_url("admin.php?action=powerpress-jquery-upload$alt_enclosure_query_string", 'powerpress-jquery-upload'); ?>&blubrryProgramKeyword=<?php echo $blubrryProgramKeyword ?>&podcast-feed=<?php echo $FeedSlug; ?>&keepThis=true&TB_iframe=true&height=350&width=530&modal=false"
```

### ⚪ FILE_UPLOAD — `views/onboarding/show_basics.php:64` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/show_basics.php
+++ b/views/onboarding/show_basics.php
@@ -64 +64 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $upload_result = wp_handle_upload($_FILES['itunes_image_file'], array('test_form' => false));
```

### ⚪ XSS — `views/onboarding/start.php:57` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/start.php
+++ b/views/onboarding/start.php
@@ -57 +57 @@
+                                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <a href="<?php echo $_GET['page'] == 'powerpressadmin_basic' ? admin_url("admin.php?import=powerpress-rss-podcast&from=onboarding") : admin_url("admin.php?import=powerpress-rss-podcast&from=gs"); ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `powerpressadmin-notifications.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:powerpress_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wp_ajax_powerpress_notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `powerpressadmin.php:4729` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:powerpress_create_subscribe_page`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax powerpress_create_subscribe_page() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `powerpressadmin.php:5219` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `powerpressadmin.php:5231` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `powerpressadmin.php:5240` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/settings_tab_other.php:110` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=siteurl)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/settings_tab_other.php:137` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=siteurl)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `shortcodes/views/forms.php:113` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `views/onboarding/start.php:57` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `powerpressadmin-metabox.php:1616` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in media_upload_powerpress_image (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `powerpressadmin-rss-import.php:465` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in import_program_info (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `powerpress.php:1015` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in powerpress_remote_fopen, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `powerpress.php:1019` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in powerpress_remote_fopen, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `powerpress.php:1023` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: SLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from SLASHED-REQUEST in powerpress_remote_fopen, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `views/onboarding/blubrry_signup.php:10` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler @file:views\onboarding\blubrry_signup.php is [ANY-LOGGED-IN? | CRITICAL] with guard=powerpress-link-blubrry and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `powerpressadmin.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -256 +256 @@
+                                    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                                     $upload_result = wp_handle_upload($_FILES['itunes_image_file'], array('action' => $_POST['action'], 'test_form' => false));
```

### ⚫ FILE_UPLOAD — `powerpressadmin.php:305` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -305 +305 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $upload_result = wp_handle_upload($_FILES['coverart_image_file'], array('action' => $_POST['action'], 'test_form' => false));
```

### ⚫ FILE_UPLOAD — `powerpressadmin.php:333` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -333 +333 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $upload_result = wp_handle_upload($_FILES['poster_image_file'], array('action' => $_POST['action'], 'test_form' => false));
```

### ⚫ FILE_UPLOAD — `powerpressadmin.php:362` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -362 +362 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $upload_result = wp_handle_upload($_FILES['audio_custom_play_button_file'], array('action' => $_POST['action'], 'test_form' => false));
```

### ⚫ FILE_UPLOAD — `powerpressadmin.php:391` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -391 +391 @@
+                        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                         $upload_result = wp_handle_upload($_FILES['video_custom_play_button_file'], array('action' => $_POST['action'], 'test_form' => false));
```

### ⚫ OPTIONS_WRITE — `powerpressadmin.php:618` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -618 +618 @@
+						// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 						update_option('powerpress_track_number',  $_POST['PowerPressTrackNumber']);
```

### ⚫ OPEN_REDIRECT — `powerpressadmin.php:1245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -1245 +1245 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $pp_nonce, home_url() ) )
                 header("Location: " . add_query_arg( '_wpnonce', $pp_nonce, admin_url("admin.php?page=powerpressadmin_onboarding.php&step=blubrrySignin&from=powerpressadmin_basic{$tab_string}{$sidenav_tab_string}")));
```

### ⚫ HEADER_INJECTION — `powerpressadmin.php:1245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -1245 +1245 @@
+                // FIX: strip CR/LF and sanitize before header( $pp_nonce )
                 header("Location: " . add_query_arg( '_wpnonce', $pp_nonce, admin_url("admin.php?page=powerpressadmin_onboarding.php&step=blubrrySignin&from=powerpressadmin_basic{$tab_string}{$sidenav_tab_string}")));
```

### ⚫ XSS — `powerpressadmin-basic.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-basic.php
+++ b/powerpressadmin-basic.php
@@ -137 +137 @@
+// FIX: esc_html( $_POST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="save_tab_pos" name="tab" value="<?php echo (empty($_POST['tab']) ? "settings-welcome" : esc_attr($_POST['tab'])); ?>" />
```

### ⚫ XSS — `powerpressadmin-basic.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-basic.php
+++ b/powerpressadmin-basic.php
@@ -138 +138 @@
+// FIX: esc_html( $_POST['sidenav-tab'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" id="save_sidenav_pos" name="sidenav-tab" value="<?php echo (empty($_POST['sidenav-tab']) ? "" : esc_attr($_POST['sidenav-tab'])); ?>" />
```

### ⚫ XSS — `powerpressadmin-defaults.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-defaults.php
+++ b/powerpressadmin-defaults.php
@@ -30 +30 @@
+		// FIX: esc_html( $Step )   /* or esc_attr / wp_kses_post depending on context */
 		<li class="pp-step-3<?php echo ($Step >= 2? ' pp-step-active':''); ?>"><h3 class="<?php echo ($Step >= 3? 'pp-step-h-completed':''); ?>"><a href="https://blubrry.com/manual/podcast-promotion/submit-podcast-to-itunes/?podcast-feed=<?php echo urlencode(get_feed_link('podcast')); ?>" target="_blank"><?php echo __('Submit your podcast to iTunes and other podcast directories', 'powerpress'); ?></a></h3></li>
```

### ⚫ XSS — `powerpressadmin-find-replace.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -199 +199 @@
+    // FIX: esc_html( $FindReplace['step'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="FindReplace[step]" value="<?php echo esc_attr($FindReplace['step']); ?>" id="replace_step" />
```

### ⚫ XSS — `powerpressadmin-find-replace.php:219` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -219 +219 @@
+            // FIX: esc_html( $FindReplace['find_string'] )   /* or esc_attr / wp_kses_post depending on context */
             <input class="find-and-replace-input" type="text" id="find_string" name="FindReplace[find_string]" value="<?php echo esc_attr($FindReplace['find_string']); ?>" maxlength="255" placeholder="MyOldSite.com/">
```

### ⚫ XSS — `powerpressadmin-find-replace.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -223 +223 @@
+            // FIX: esc_html( $FindReplace['replace_string'] )   /* or esc_attr / wp_kses_post depending on context */
             <input class="find-and-replace-input" type="text" id="replace_string" name="FindReplace[replace_string]" value="<?php echo esc_attr($FindReplace['replace_string']); ?>" maxlength="255" placeholder="MyPowerPressSite.com/">
```

### ⚫ XSS — `powerpressadmin-find-replace.php:237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-find-replace.php
+++ b/powerpressadmin-find-replace.php
@@ -237 +237 @@
+                // FIX: esc_html( $FindReplaceResults )   /* or esc_attr / wp_kses_post depending on context */
                 <p class="pp-tools-text"><?php echo sprintf( __('Found %d results with "%s"', 'powerpress'), count($FindReplaceResults), "<span class=\"find_string strong\">". esc_attr($FindReplace['find_string']). "</span>"); ?></p>
```

### ⚫ XSS — `powerpressadmin-jquery.php:592` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -592 +592 @@
+			// FIX: esc_html( $blubrryProgramKeyword )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="Settings[blubrry_program_keyword]" id="blubrry_program_keyword" value="<?php echo htmlspecialchars($blubrryProgramKeyword); ?>" />
```

### ⚫ XSS — `powerpressadmin-jquery.php:596` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -596 +596 @@
+			// FIX: esc_html( $blubrryProgramKeyword )   /* or esc_attr / wp_kses_post depending on context */
 			<h2><?php echo __('Select Media', 'powerpress') ?> <?php echo ( $blubrryProgramKeyword != '!selectPodcast' &&  $blubrryProgramKeyword != '!nodefault') ? '- '. htmlspecialchars($Programs[$blubrryProgramKeyword]) : null ?></h2>
```

### ⚫ XSS — `powerpressadmin-jquery.php:700` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -700 +700 @@
+                                            // FIX: esc_html( $FeedSlug )   /* or esc_attr / wp_kses_post depending on context */
                                             <a href="<?php echo admin_url() . wp_nonce_url("admin.php?action=powerpress-jquery-media-delete", 'powerpress-jquery-media-delete'); ?>&amp;podcast-feed=<?php echo $FeedSlug; ?>&amp;blubrryProgramKeyword=<?php echo urlencode($blubrryProgramKeyword); ?>&amp;delete=<?php echo !empty($data['name']) ? urlencode($data['name']) : ''; ?>"
```

### ⚫ XSS — `powerpressadmin-jquery.php:2007` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-jquery.php
+++ b/powerpressadmin-jquery.php
@@ -2007 +2007 @@
+            // FIX: esc_html( $shape )   /* or esc_attr / wp_kses_post depending on context */
             echo '<a href="#" style="width:250px;" class="pp-sub-btn' . $shape . ' pp-sub-itunes" title="'. esc_attr( __('Subscribe on Apple Podcasts', 'powerpress') ) .'" style="width: 90% !important;"><span class="pp-sub-ic"></span> '. esc_attr( __('Apple Podcasts', 'powerpress') ) .'</a></div>';
```

### ⚫ XSS — `powerpressadmin-mt.php:789` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-mt.php
+++ b/powerpressadmin-mt.php
@@ -789 +789 @@
+// FIX: esc_html( $_GET['include_only_ext'] )   /* or esc_attr / wp_kses_post depending on context */
 <p><label><?php echo __('Include Only', 'powerpress'); ?></label><input type="text" name="include_only_ext" value="<?php if( !empty($_GET['include_only_ext']) ) echo htmlspecialchars($_GET['include_only_ext']); ?>" style="width: 240px;" />
```

### ⚫ XSS — `powerpressadmin-podpress.php:825` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-podpress.php
+++ b/powerpressadmin-podpress.php
@@ -825 +825 @@
+// FIX: esc_html( $_GET['include_only_ext'] )   /* or esc_attr / wp_kses_post depending on context */
 <p><label><?php echo __('Include Only', 'powerpress'); ?></label><input type="text" name="include_only_ext" value="<?php if( !empty($_GET['include_only_ext']) ) echo htmlspecialchars($_GET['include_only_ext']); ?>" style="width: 240px;" /> <?php echo __('(leave blank for all media)', 'powerpress'); ?><br />
```

### ⚫ XSS — `powerpressadmin-rss-import.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -102 +102 @@
+// FIX: esc_html( $_REQUEST['import'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="import" value="<?php echo( !empty($_REQUEST['import']) ? htmlspecialchars($_REQUEST['import']) : ''); ?>" />
```

### ⚫ XSS — `powerpressadmin-rss-import.php:1229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -1229 +1229 @@
+			// FIX: esc_html( $_POST['podcast_feed_url'] )   /* or esc_attr / wp_kses_post depending on context */
 			?><?php _e(' from URL: ', 'powerpress'); echo esc_html($_POST['podcast_feed_url']) ?></h5><hr /><?php
```

### ⚫ XSS — `powerpressadmin-rss-import.php:1964` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin-rss-import.php
+++ b/powerpressadmin-rss-import.php
@@ -1964 +1964 @@
+			// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<p>'.	htmlspecialchars($response->get_error_message()) .'<p>';
```

### ⚫ XSS — `powerpressadmin.php:3628` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3628 +3628 @@
+        // FIX: esc_html( $_POST['tab'] )   /* or esc_attr / wp_kses_post depending on context */
         document.getElementById("<?php echo sanitize_key($_POST['tab']); ?>").click();
```

### ⚫ XSS — `powerpressadmin.php:3630` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3630 +3630 @@
+        // FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
         document.getElementById("<?php echo sanitize_key($_GET['tab']); ?>").click();
```

### ⚫ XSS — `powerpressadmin.php:3633` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3633 +3633 @@
+        // FIX: esc_html( $_POST['sidenav-tab'] )   /* or esc_attr / wp_kses_post depending on context */
         document.getElementById("<?php echo sanitize_key($_POST['sidenav-tab']); ?>").click();
```

### ⚫ XSS — `powerpressadmin.php:3635` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -3635 +3635 @@
+        // FIX: esc_html( $_GET['sidenav-tab'] )   /* or esc_attr / wp_kses_post depending on context */
         document.getElementById("<?php echo sanitize_key($_GET['sidenav-tab']); ?>").click();
```

### ⚫ XSS — `powerpressadmin.php:5783` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/powerpressadmin.php
+++ b/powerpressadmin.php
@@ -5783 +5783 @@
+		// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 		echo htmlspecialchars($value);
```

### ⚫ XSS — `shortcodes/views/forms.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -79 +79 @@
+                           // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo !empty($error) ? esc_attr($_POST['feedUrl'] ?? '') : ''; ?>"  required autofocus>
```

### ⚫ XSS — `shortcodes/views/forms.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -84 +84 @@
+                           // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo !empty($error) ? esc_attr($_POST['showName'] ?? '') : ''; ?>" required>
```

### ⚫ XSS — `shortcodes/views/forms.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -89 +89 @@
+                           // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo !empty($error) ? esc_attr($_POST['podcasterName'] ?? '') : ''; ?>" required>
```

### ⚫ XSS — `shortcodes/views/forms.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -94 +94 @@
+                           // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo !empty($error) ? esc_attr($_POST['websiteUrl'] ?? '') : ''; ?>" maxlength="255">
```

### ⚫ XSS — `shortcodes/views/forms.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -99 +99 @@
+                           // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo !empty($error) ? esc_attr($_POST['listingUrl'] ?? '') : ''; ?>" maxlength="255">
```

### ⚫ XSS — `shortcodes/views/forms.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/forms.php
+++ b/shortcodes/views/forms.php
@@ -104 +104 @@
+                              // FIX: esc_html( $error )   /* or esc_attr / wp_kses_post depending on context */
                               value="<?php echo !empty($error) ? esc_textarea($_POST['applicationNote'] ?? '') : ''; ?>" placeholder="Share a bit about your show and what excites you about joining this network. (optional)"></textarea>
```

### ⚫ XSS — `shortcodes/views/program.php:56` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/program.php
+++ b/shortcodes/views/program.php
@@ -56 +56 @@
+                // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                 <a id="share" href="<?php echo htmlspecialchars($_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] . $_SERVER['QUERY_STRING']); ?>" class="text-decoration-none" data-toggle="lightbox" data-title="Share" data-gallery="remove-load" data-width="1200">
```

### ⚫ XSS — `shortcodes/views/program.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/program.php
+++ b/shortcodes/views/program.php
@@ -222 +222 @@
+        // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
         html: SetShareOptions(<?php echo "'" . htmlspecialchars($_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'] . $_SERVER['QUERY_STRING']) . htmlspecialchars($props[0]->program_title) . "'"; ?>,<?php echo "'" . htmlspecialchars($props[0]->program_title) . "'";?>),
```

### ⚫ XSS — `shortcodes/views/results.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/results.php
+++ b/shortcodes/views/results.php
@@ -35 +35 @@
+                // FIX: esc_html( $pathParts[1] )   /* or esc_attr / wp_kses_post depending on context */
                 href="/<?php echo $pathParts[1] ?>/page/<?php echo $props['paged'] - 1; ?>/<?php if (!empty($_SERVER['QUERY_STRING'])) echo "?" . htmlspecialchars($_SERVER['QUERY_STRING']); ?>"
```

### ⚫ XSS — `shortcodes/views/results.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/shortcodes/views/results.php
+++ b/shortcodes/views/results.php
@@ -41 +41 @@
+                // FIX: esc_html( $pathParts[1] )   /* or esc_attr / wp_kses_post depending on context */
                 href="/<?php echo $pathParts[1] ?>/page/<?php echo $props['paged'] + 1; ?>/<?php if (!empty($_SERVER['QUERY_STRING'])) echo "?" . htmlspecialchars($_SERVER['QUERY_STRING']); ?>"
```

### ⚫ XSS — `views/onboarding/blubrry_signin.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -44 +44 @@
+                // FIX: esc_html( $auth )   /* or esc_attr / wp_kses_post depending on context */
                 echo '<script>window.location.href = "' . $auth->getApiUrl() . 'oauth2/' . $path . '?response_type=code&client_id=' . $result['temp_client_id'] . '&client_secret=' . $result['temp_client_secret'] . '&state=' . $state . '&redirect_uri=' . urlencode($redirect_uri) . $actType . '";</script>';
```

### ⚫ XSS — `views/onboarding/blubrry_signin.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -52 +52 @@
+                    // FIX: esc_html( $_GET['from'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<script>window.location.href = "' . admin_url("admin.php?page=" . htmlspecialchars($_GET['from']) . "{$tab_string}{$sidenav_tab_string}") . '";</script>';
```

### ⚫ XSS — `views/onboarding/blubrry_signin.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -65 +65 @@
+                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<script>window.location.href = "' . admin_url("admin.php?page=" . htmlspecialchars($_GET['page']) . "&step=nohost") . '";</script>';
```

### ⚫ XSS — `views/onboarding/blubrry_signin.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -176 +176 @@
+                                    // FIX: esc_html( $_REQUEST['_wpnonce'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <form action="<?php echo esc_attr(add_query_arg('_wpnonce', $_REQUEST['_wpnonce'], admin_url("admin.php?page={$_GET['page']}&step=blubrrySignin{$from_string}"))); ?>"
```

### ⚫ XSS — `views/onboarding/blubrry_signin.php:342` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/blubrry_signin.php
+++ b/views/onboarding/blubrry_signin.php
@@ -342 +342 @@
+                    // FIX: esc_html( $_GET['from'] )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<script>window.location.href = "' . admin_url("admin.php?page=" . htmlspecialchars($_GET['from']) . "{$tab_string}{$sidenav_tab_string}") . '";</script>';
```

### ⚫ XSS — `views/onboarding/show_basics.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/show_basics.php
+++ b/views/onboarding/show_basics.php
@@ -87 +87 @@
+        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<script>window.location.href = "' . admin_url("admin.php?page=" . htmlspecialchars($_GET['page']) . "&step=nohost") . '";</script>';
```

### ⚫ XSS — `views/onboarding/start.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/onboarding/start.php
+++ b/views/onboarding/start.php
@@ -37 +37 @@
+                                        // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <a href="<?php echo admin_url("admin.php?page=" . htmlspecialchars($_GET['page']) . "&step=showBasics"); ?>">
```

### ⚫ SQL_INJECTION — `powerpressadmin.php:837` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis sqli: $term_info reaches an unprepared query from SLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### ⚫ SSRF — `powerpress.php:904` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `raw cURL`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: SLASHED-REQUEST reaches an unvalidated raw cURL from SLASHED-REQUEST in powerpress_remote_fopen, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          powerpress
Version:         11.17.9
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      109  FalsePositives(x-verified): 48
Root Cause:      echo $html;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
