# Vulnerability Scan Report — `wpforo` v3.1.4

- Generated: 2026-07-26 09:41:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c401ca6b5ec6d7c77b269a0e4b2b47b10144af89403a4f297cc6554d1f2b3c57`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| 🟡 likely_true_positive_semgrep | 15 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 18 |
| 🟣 authz_review | 15 |
| ⚪ needs_review | 20 |
| ⚫ likely_false_positive | 31 |

## Findings (candidates / confirmed)

### 🟠 LFI — `admin/listtables/Members.php:367` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/listtables/Members.php
+++ b/admin/listtables/Members.php
@@ -367 +367 @@
+        // FIX: use an allowlist; validate_file($s) and restrict to a known base dir
         if( $s = wpfval( $_REQUEST, 's' ) ) $args['include'] = WPF()->member->search( $s, $search_fields );
```

### 🟠 LFI — `admin/listtables/Phrases.php:235` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/listtables/Phrases.php
+++ b/admin/listtables/Phrases.php
@@ -235 +235 @@
+        // FIX: use an allowlist; validate_file($s) and restrict to a known base dir
         if( $s = wpfval( $_REQUEST, 's' ) ) $args['include'] = WPF()->phrase->search( $s );
```

### 🟠 FILE_UPLOAD — `classes/Members.php:1275` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/classes/Members.php
+++ b/classes/Members.php
@@ -1275 +1275 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 if( wpfval( $_FILES, 'data', 'tmp_name', $field_name ) && ! move_uploaded_file(
```

### 🟠 FILE_UPLOAD — `classes/Phrases.php:248` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/classes/Phrases.php
+++ b/classes/Phrases.php
@@ -248 +248 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				if( move_uploaded_file( sanitize_text_field( $_FILES['add_lang']['tmp_name']['xml'] ), WPFORO_DIR . '/admin/assets/xml/' . $xmlfile ) ) {
```

### 🟠 FILE_UPLOAD — `classes/PostMeta.php:492` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/classes/PostMeta.php
+++ b/classes/PostMeta.php
@@ -492 +492 @@
+								// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 								if( is_dir( $attach_dir ) && move_uploaded_file( $tmp_name, $attach_path ) ) {
```

### 🟠 XSS — `includes/functions.php:1038` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1038 +1038 @@
+			// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<a class='nav-tab $class $class_attr' href='?page=" . (string) wpfval( $_GET, 'page' ) . "&tab=" . ( $subtab ? $current : $tab ) . "$sub'>$name</a>";
```

### 🟠 XSS — `integrations/legal.php:32` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/integrations/legal.php
+++ b/integrations/legal.php
@@ -32 +32 @@
+// FIX: esc_html( $str_privacy_text )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $str_privacy_text; ?>
```

### 🟠 XSS — `integrations/legal.php:180` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/integrations/legal.php
+++ b/integrations/legal.php
@@ -180 +180 @@
+// FIX: esc_html( $str_privacy_text )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $str_privacy_text; ?>
```

### 🟡 XSS — `admin/pages/phrase.php:92` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/pages/phrase.php
+++ b/admin/pages/phrase.php
@@ -92 +92 @@
+// FIX: esc_html( $phrase['phraseid'] )   /* or esc_attr / wp_kses_post depending on context */
 <label for="phrase-<?php echo $phrase['phraseid']; ?>">
```

### 🟡 XSS — `admin/pages/phrase.php:99` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/pages/phrase.php
+++ b/admin/pages/phrase.php
@@ -99 +99 @@
+// FIX: esc_html( $phrase['phraseid'] )   /* or esc_attr / wp_kses_post depending on context */
 id="phrase-<?php echo $phrase['phraseid']; ?>"
```

### 🟡 LFI — `admin/pages/settings.php:69` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/pages/settings.php
+++ b/admin/pages/settings.php
@@ -69 +69 @@
+// FIX: use an allowlist; validate_file($imp_exp) and restrict to a known base dir
 <?php include_once WPFORO_DIR . '/admin/settings/' . $imp_exp . ".php"; ?>
```

### 🟡 XSS — `admin/tools-tabs/debug.php:99` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/tools-tabs/debug.php
+++ b/admin/tools-tabs/debug.php
@@ -99 +99 @@
+// FIX: esc_html( $_SERVER['SERVER_SOFTWARE'] )   /* or esc_attr / wp_kses_post depending on context */
 <td class="wpf-dw-td-value"><?php echo $_SERVER['SERVER_SOFTWARE'] ?></td>
```

### 🟡 SSRF — `classes/API.php:717` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/API.php
+++ b/classes/API.php
@@ -717 +717 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 LFI — `classes/Actions.php:3454` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Actions.php
+++ b/classes/Actions.php
@@ -3454 +3454 @@
+// FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
 include $file_path;
```

### 🟡 SQLI — `classes/Forums.php:1102` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Forums.php
+++ b/classes/Forums.php
@@ -1102 +1102 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $_GET['id'] )   /* never interpolate raw */
 if( isset( $_GET['id'] ) ) return WPF()->db->get_var( "SELECT `forumid` FROM `" . WPF()->tables->topics . "` WHERE `topicid` = " . wpforo_bigintval( $_GET['id'] ) );
```

### 🟡 DESERIALIZE — `classes/Forums.php:1114` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/Forums.php
+++ b/classes/Forums.php
@@ -1114 +1114 @@
+// FIX: json_decode($permissions_arr) OR unserialize($permissions_arr, ['allowed_classes' => false])
 $permissions_arr = unserialize( $permissions_srlz );
```

### 🟡 XSS — `includes/functions.php:1528` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1528 +1528 @@
+// FIX: esc_html( $echo )   /* or esc_attr / wp_kses_post depending on context */
 if( $echo ) echo $d;
```

### 🟡 SQLI — `includes/hooks.php:760` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -760 +760 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $post )   /* never interpolate raw */
 $post = WPF()->db->get_row(
```

### 🟡 SQLI — `includes/hooks.php:858` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -858 +858 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $forumid )   /* never interpolate raw */
 $forumid = WPF()->db->get_var( $sql );
```

### 🟡 SQLI — `includes/hooks.php:867` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -867 +867 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $sql )   /* never interpolate raw */
 if( false !== WPF()->db->query( $sql ) ) {
```

### 🟡 SQLI — `includes/hooks.php:875` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -875 +875 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $sql )   /* never interpolate raw */
 if( false !== WPF()->db->query( $sql ) ) {
```

### 🟡 XSS — `includes/hooks.php:1372` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -1372 +1372 @@
+// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 echo WPF()->post->get_url( $post );
```

### 🟡 XSS — `includes/hooks.php:3462` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -3462 +3462 @@
+// FIX: esc_html( $results )   /* or esc_attr / wp_kses_post depending on context */
 echo implode( "\n", $results );
```

### 🟢 LFI — `classes/Actions.php:2019` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/Actions.php
+++ b/classes/Actions.php
@@ -2019 +2019 @@
+// FIX: use an allowlist; validate_file($topicids) and restrict to a known base dir
 'include'   => $topicids,
```

### 🟢 XSS — `includes/functions-template.php:905` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $fields)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/functions-template.php
+++ b/includes/functions-template.php
@@ -905 +905 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟢 LFI — `includes/functions.php:3981` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -3981 +3981 @@
+// FIX: use an allowlist; validate_file($dirty) and restrict to a known base dir
 $dirty = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟢 PATH_TRAVERSAL — `includes/functions.php:4005` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -4005 +4005 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 file_put_contents( $file, $clean ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_read_file_put_contents
```

### 🔵 XSS — `admin/pages/forum.php:318` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -318 +318 @@
+                                            // FIX: esc_html( $data['is_cat'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <select id="parent" name="forum[parentid]" class="postform" <?php echo( isset( $data['is_cat'] ) && $data['is_cat'] == 1 ? 'disabled' : '' ) ?>>
```

### 🔵 XSS — `admin/pages/forum.php:327` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -327 +327 @@
+                                                                                                                             // FIX: esc_html( $data['is_cat'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                                                                              value="1" <?php echo( isset( $data['is_cat'] ) && $data['is_cat'] == 1 ? 'checked' : '' ) ?>/>
```

### 🔵 XSS — `admin/pages/forum.php:335` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -335 +335 @@
+                                                // FIX: esc_html( $data['is_cat'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 echo( isset( $data['is_cat'] ) && $data['is_cat'] == 1 ? '' : 'disabled="TRUE"' ); ?> >
```

### 🔵 XSS — `admin/pages/forum.php:356` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -356 +356 @@
+                                            // FIX: esc_html( $data['slug'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <a class="preview button" href="<?php echo wpforo_home_url( ( isset( $data['slug'] ) ? $data['slug'] : '' ) ) ?>" target="wp-preview" id="post-preview"
```

### 🔵 XSS — `admin/pages/forum.php:393` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -393 +393 @@
+                                    // FIX: esc_html( $data['is_cat'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <div id="wpf-private-topics-option" class="wpf-forum-additional-options" style="margin-top: 15px;<?php echo ( isset( $data['is_cat'] ) && $data['is_cat'] == 1 ) ? ' display: none;' : ''; ?>">
```

### 🔵 XSS — `admin/pages/forum.php:397` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -397 +397 @@
+                                                // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
                                                 <input id="make_topics_private" type="checkbox" name="forum[type]" value="ticket_forum" <?php echo ( wpfval( $data, 'type' ) === 'ticket_forum' ) ? 'checked' : ''; ?> />
```

### 🔵 XSS — `admin/pages/forum.php:414` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -414 +414 @@
+                            // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
                             <div id="forum_layout" class="postbox" <?php if( ! wpfkey( $data, 'is_cat' ) && ! $is_boxed_layout ) echo 'style="display: none"'; ?>>
```

### 🔵 XSS — `admin/pages/forum.php:437` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -437 +437 @@
+                                                 // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
                                                  class="wpf-fl-box <?php if( wpfkey( $data, 'is_cat' ) && $layout['id'] == $data['layout'] ) echo 'wpf-fl-active' ?>">
```

### 🔵 XSS — `admin/pages/forum.php:451` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -451 +451 @@
+                                                    // FIX: esc_html( $layout['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                                     ) ?>" <?php echo( $layout['id'] == $data['layout'] ? ' checked="checked" ' : '' ); ?> /> --></h4>
```

### 🔵 XSS — `admin/pages/usergroup.php:399` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -399 +399 @@
+                    // FIX: esc_html( $group['groupid'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="usergroup[groupid]" value="<?php echo $group['groupid'] ?>">
```

### 🔵 XSS — `admin/pages/usergroup.php:404` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -404 +404 @@
+								// FIX: esc_html( $group['groupid'] )   /* or esc_attr / wp_kses_post depending on context */
 								if( $group['groupid'] === 4 ) echo '<span>: ' . __( 'Guest', 'wpforo' ) . '</span>'; ?>
```

### 🔵 XSS — `admin/pages/usergroup.php:413` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -413 +413 @@
+                                       // FIX: esc_html( $group['color'] )   /* or esc_attr / wp_kses_post depending on context */
                                        value="<?php echo $group['color'] ?>">
```

### 🔵 XSS — `admin/pages/usergroup.php:415` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -415 +415 @@
+                                       // FIX: esc_html( $group['color'] )   /* or esc_attr / wp_kses_post depending on context */
                                        value="<?php echo $group['color'] ?>">
```

### 🔵 XSS — `admin/pages/usergroup.php:417` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -417 +417 @@
+                                    // FIX: esc_html( $group['color'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="checkbox" name="usergroup[wpfugc]" value="default" <?php echo ! $group['color'] ? 'checked="checked"' : '' ?>>
```

### 🔵 XSS — `admin/pages/usergroup.php:451` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -451 +451 @@
+                                    // FIX: esc_html( $group['visible'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="checkbox" name="usergroup[visible]" value="1" <?php echo $group['visible'] ? 'checked' : '' ?>>
```

### 🔵 XSS — `admin/pages/usergroup.php:458` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -458 +458 @@
+                                        // FIX: esc_html( $group['secondary'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="checkbox" name="usergroup[secondary]" value="1" <?php echo $group['secondary'] ? 'checked' : '' ?>>
```

### 🔵 XSS — `admin/tools-tabs/debug.php:75` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/tools-tabs/debug.php
+++ b/admin/tools-tabs/debug.php
@@ -75 +75 @@
+										// FIX: esc_html( $_COOKIE )   /* or esc_attr / wp_kses_post depending on context */
 										echo wpforo_display_array_data( $_COOKIE, $keys );
```

### 🔵 LFI — `classes/Actions.php:3324` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/Actions.php
+++ b/classes/Actions.php
@@ -3324 +3324 @@
+			// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 			$json = file_get_contents( $_FILES['wpfsimpjson']['tmp_name'] );
```

### ⚪ XSS — `admin/listtables/Moderations.php:397` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/listtables/Moderations.php
+++ b/admin/listtables/Moderations.php
@@ -397 +397 @@
+                // FIX: esc_html( $filter_by_type )   /* or esc_attr / wp_kses_post depending on context */
                 <option value="topic" <?php echo( $filter_by_type === 'topic' ? 'selected' : '' ) ?>><?php _e('Topic', 'wpforo') ?></option>
```

### ⚪ XSS — `admin/listtables/Moderations.php:398` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/listtables/Moderations.php
+++ b/admin/listtables/Moderations.php
@@ -398 +398 @@
+                // FIX: esc_html( $filter_by_type )   /* or esc_attr / wp_kses_post depending on context */
                 <option value="reply" <?php echo( $filter_by_type === 'reply' ? 'selected' : '' ) ?>><?php _e('Reply', 'wpforo') ?></option>
```

### ⚪ XSS — `admin/pages/usergroup.php:76` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -76 +76 @@
+                                    // FIX: esc_html( $group['groupid'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <select name="wpf_synch_roles[<?php echo $group['groupid'] ?>]" style="background:#FDFDFD; display:inline; max-width: 80%;">
```

### ⚪ XSS — `admin/pages/usergroup.php:82` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -82 +82 @@
+                                    // FIX: esc_html( $group['role'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <span style="font-size: 14px; vertical-align: bottom;">&nbsp;<?php echo $group['role']; ?></span>
```

### ⚪ XSS — `admin/pages/usergroup.php:131` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -131 +131 @@
+                            // FIX: esc_html( $group['access'] )   /* or esc_attr / wp_kses_post depending on context */
                             <strong><?php echo wpfval( WPF()->perm->accesses, $group['access'], 'title' ); ?></strong>
```

### ⚪ XSS — `admin/pages/usergroup.php:135` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -135 +135 @@
+                                                                                                                                                                // FIX: esc_html( $group['color'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                                                                                                                 value="<?php echo $group['color'] ?>"
```

### ⚪ XSS — `admin/pages/usergroup.php:139` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -139 +139 @@
+                            // FIX: esc_html( $group['groupid'] )   /* or esc_attr / wp_kses_post depending on context */
                             <strong><?php echo $group['groupid'] ?></strong>
```

### ⚪ LFI — `classes/Forums.php:612` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Forums.php
+++ b/classes/Forums.php
@@ -612 +612 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include        = $args['include'];
```

### ⚪ LFI — `classes/Phrases.php:118` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Phrases.php
+++ b/classes/Phrases.php
@@ -118 +118 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include   = $args['include'];
```

### ⚪ LFI — `classes/Posts.php:682` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Posts.php
+++ b/classes/Posts.php
@@ -682 +682 @@
+		// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 		$args['include']  = wpforo_parse_args( $args['include'] );
```

### ⚪ LFI — `classes/Posts.php:686` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Posts.php
+++ b/classes/Posts.php
@@ -686 +686 @@
+		// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 		if( ! empty( $args['include'] ) ) $wheres[] = $table_as_prefix . "`postid` IN(" . implode( ',', array_map( 'wpforo_bigintval', $args['include'] ) ) . ")";
```

### ⚪ LFI — `classes/Topics.php:1670` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Topics.php
+++ b/classes/Topics.php
@@ -1670 +1670 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include   = $args['include'];
```

### ⚪ XSS — `includes/hooks.php:1930` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -1930 +1930 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		printf( '<div class="%1$s"><p>%2$s</p></div>', $class, $message );
```

### ⚪ XSS — `includes/hooks.php:3571` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -3571 +3571 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		printf( '<div id="wpforo-admin-notice-recaptcha" class="%1$s"><p>%2$s</p></div>', $class, $message );
```

### ⚪ XSS — `includes/hooks.php:3614` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -3614 +3614 @@
+		// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 		printf( '<div class="%1$s"><p>%2$s</p></div>', $class, $message );
```

### ⚪ XSS — `widgets/Forums.php:83` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/Forums.php
+++ b/widgets/Forums.php
@@ -83 +83 @@
+		// FIX: esc_html( $instance['title'] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( $instance['title'] ) echo $args['before_title'] . apply_filters( 'widget_title', $instance['title'] ) . $args['after_title'];
```

### ⚪ XSS — `widgets/OnlineMembers.php:92` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/OnlineMembers.php
+++ b/widgets/OnlineMembers.php
@@ -92 +92 @@
+		// FIX: esc_html( $instance['title'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( $instance['title'] ) echo $args['before_title'] . apply_filters( 'widget_title', $instance['title'] ) . $args['after_title'];
```

### ⚪ XSS — `widgets/RecentPosts.php:272` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/RecentPosts.php
+++ b/widgets/RecentPosts.php
@@ -272 +272 @@
+        // FIX: esc_html( $instance['title'] )   /* or esc_attr / wp_kses_post depending on context */
         if( ! empty( $instance['title'] ) ) echo $args['before_title'] . apply_filters( 'widget_title', $instance['title'] ) . $args['after_title'];
```

### ⚪ XSS — `widgets/RecentTopics.php:200` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/RecentTopics.php
+++ b/widgets/RecentTopics.php
@@ -200 +200 @@
+        // FIX: esc_html( $instance['title'] )   /* or esc_attr / wp_kses_post depending on context */
         if( ! empty( $instance['title'] ) ) echo $args['before_title'] . apply_filters( 'widget_title', $instance['title'] ) . $args['after_title'];
```

### ⚪ XSS — `widgets/Tags.php:76` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/widgets/Tags.php
+++ b/widgets/Tags.php
@@ -76 +76 @@
+		// FIX: esc_html( $instance['title'] )   /* or esc_attr / wp_kses_post depending on context */
 		if( $instance['title'] ) echo $args['before_title'] . apply_filters( 'widget_title', $instance['title'] ) . $args['after_title'];
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Actions.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_deactivate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax deactivate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Actions.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_dissmiss_recaptcha_note`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dissmiss_recaptcha_note() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Actions.php:61` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_acp_toggle`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax acp_toggle() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/AIClient.php:148` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_save_ai_preferences`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_save_ai_preferences() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/hooks.php:1323` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpforo_qa_comment_loadrest`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpforo_qa_comment_loadrest() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/hooks.php:697` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_answer_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax wpf_answer() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/hooks.php:1038` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_delete_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax wpf_delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/subscriptions/classes/Actions.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpforo_subscribe_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler subscribe() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/subscriptions/classes/Actions.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_subscribe_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax subscribe() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/subscriptions/classes/Actions.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_unsubscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax unsubscribe() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/revisions/classes/Actions.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpforo_delete_revision`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_delete_revision() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/revisions/classes/Actions.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_delete_revision`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_delete_revision() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/reactions/classes/Actions.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_react`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax react() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/reactions/classes/Actions.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_unreact`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax unreact() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/bookmarks/classes/Actions.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpforo_unbookmark`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax unbookmark() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/listtables/Moderations.php:383` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/listtables/Moderations.php
+++ b/admin/listtables/Moderations.php
@@ -383 +383 @@
+                        // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="<?php echo esc_attr( $key ) ?>" <?php echo( $filter_by_status === $key ? 'selected' : '' ) ?>><?php echo esc_html( $status ) ?></option>
```

### ⚫ XSS — `admin/pages/forum.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -273 +273 @@
+                    // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="hidden" name="forum[forumid]" value="<?php echo (int) wpfval( $_GET, 'id' ) ?>">
```

### ⚫ XSS — `admin/pages/forum.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -279 +279 @@
+                        // FIX: esc_html( $data['order'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="forum[order]" value="<?php echo esc_attr( isset( $data['order'] ) ? $data['order'] : '' ) ?>"/>
```

### ⚫ XSS — `admin/pages/forum.php:284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -284 +284 @@
+                                        // FIX: esc_html( $data['title'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input id="title" name="forum[title]" type="text" value="<?php echo esc_attr( isset( $data['title'] ) ? $data['title'] : '' ) ?>" size="40" autocomplete="off"
```

### ⚫ XSS — `admin/pages/forum.php:351` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -351 +351 @@
+                                            // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
                                             <a class="wpf-delete button" href="?page=<?php echo wpforo_prefix_slug( 'forums' ) ?>&id=<?php echo intval( wpfval( $data, 'forumid' ) ) ?>&action=del"
```

### ⚫ XSS — `admin/pages/forum.php:432` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -432 +432 @@
+                                        // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" id="wpf-current-layout" name="wpf-current-layout" value="<?php if( wpfval( $data, 'layout' ) ) echo intval( $data['layout'] ) ?>">
```

### ⚫ XSS — `admin/pages/forum.php:465` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -465 +465 @@
+                                        // FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
                                         <div id="wpf-forum-cover" style="background-image: url('<?php echo esc_url_raw( (string) wpfval( $data, 'cover_url' ) ) ?>')">
```

### ⚫ XSS — `admin/pages/forum.php:526` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -526 +526 @@
+                                    // FIX: esc_html( $data['slug'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input name="forum[slug]" type="text" value="<?php echo esc_attr( isset( $data['slug'] ) ? $data['slug'] : '' ) ?>" size="40"/>
```

### ⚫ XSS — `admin/pages/forum.php:540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -540 +540 @@
+                                        // FIX: esc_html( $data['icon'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <div><input name="forum[icon]" value="<?php echo ( isset( $data['icon'] ) && $data['icon'] ) ? esc_attr( $data['icon'] ) : 'fas fa-comments'; ?>" type="text">
```

### ⚫ XSS — `admin/pages/forum.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/forum.php
+++ b/admin/pages/forum.php
@@ -555 +555 @@
+                                        // FIX: esc_html( $data['meta_desc'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <textarea name="forum[meta_desc]" rows="3" cols="40"><?php echo esc_html( isset( $data['meta_desc'] ) ? $data['meta_desc'] : '' ) ?></textarea>
```

### ⚫ XSS — `admin/pages/overview.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/overview.php
+++ b/admin/pages/overview.php
@@ -55 +55 @@
+                                            // FIX: esc_html( $_SERVER['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
                                             <td class="wpf-dw-td-value"><?php echo esc_html( $_SERVER['HTTP_USER_AGENT'] ) ?></td>
```

### ⚫ XSS — `admin/pages/settings.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/settings.php
+++ b/admin/pages/settings.php
@@ -64 +64 @@
+							// FIX: esc_html( $_GET['wpf_settings_imp_exp'] )   /* or esc_attr / wp_kses_post depending on context */
 							<?php echo esc_html( __( ucfirst( $_GET['wpf_settings_imp_exp'] ), 'wpforo' ) ); ?>
```

### ⚫ XSS — `admin/pages/settings.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/settings.php
+++ b/admin/pages/settings.php
@@ -65 +65 @@
+                            // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                             <a class="wpf-back" href="<?php echo esc_url_raw( admin_url( "admin.php?page=" . wpfval( $_GET, 'page' ) ) ); ?>"><span
```

### ⚫ XSS — `admin/pages/settings.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/settings.php
+++ b/admin/pages/settings.php
@@ -91 +91 @@
+                                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="<?php echo esc_url_raw( admin_url( "admin.php?page=" . $_GET['page'] . "&wpf_tab=" . $tab_key ) ); ?>"
```

### ⚫ XSS — `admin/pages/settings.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/settings.php
+++ b/admin/pages/settings.php
@@ -98 +98 @@
+                                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <a href="<?php echo esc_url_raw( admin_url( "admin.php?page=" . $_GET['page'] . "&wpf_tab=" . $tab_key ) ); ?>"
```

### ⚫ XSS — `admin/pages/settings.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/settings.php
+++ b/admin/pages/settings.php
@@ -133 +133 @@
+                                // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <a href="<?php echo esc_url_raw( admin_url( "admin.php?page=" . $_GET['page'] . "&wpf_tab=" . $addon_key ) ); ?>"
```

### ⚫ XSS — `admin/pages/settings.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/settings.php
+++ b/admin/pages/settings.php
@@ -140 +140 @@
+                                    // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <a href="<?php echo esc_url_raw( admin_url( "admin.php?page=" . $_GET['page'] . "&wpf_tab=" . $addon_key ) ); ?>"
```

### ⚫ XSS — `admin/pages/settings.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/settings.php
+++ b/admin/pages/settings.php
@@ -164 +164 @@
+                            // FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
                             <a class="wpf-back" href="<?php echo esc_url_raw( admin_url( "admin.php?page=" . wpfval( $_GET, 'page' ) ) ); ?>"><span
```

### ⚫ XSS — `admin/pages/usergroup.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -64 +64 @@
+                    // FIX: esc_html( $group['groupid'] )   /* or esc_attr / wp_kses_post depending on context */
                     <tr id="usergroup-<?php echo intval( $group['groupid'] ) ?>" class="format-standard hentry alternate iedit" valign="top">
```

### ⚫ XSS — `admin/pages/usergroup.php:93` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -93 +93 @@
+									// FIX: esc_html( $group['name'] )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo esc_html( $group['name'] ) ?>
```

### ⚫ XSS — `admin/pages/usergroup.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -107 +107 @@
+                                                      // FIX: esc_html( $group['groupid'] )   /* or esc_attr / wp_kses_post depending on context */
                                                       href="<?php echo admin_url( 'admin.php?page=' . wpforo_prefix_slug( 'members' ) . '&filter_by_group=' . intval( $group['groupid'] ) ) ?>"
```

### ⚫ XSS — `admin/pages/usergroup.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -113 +113 @@
+                                // FIX: esc_html( $group['groupid'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <strong><a class="row-title" href="<?php echo admin_url( 'admin.php?page=' . wpforo_prefix_slug( 'members' ) . '&filter_by_group=' . intval( $group['groupid'] ) ) ?>"
```

### ⚫ XSS — `admin/pages/usergroup.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -115 +115 @@
+                                                // FIX: esc_html( $group['count'] )   /* or esc_attr / wp_kses_post depending on context */
                                                 class="fas fa-user"></i>&nbsp; <?php echo intval( $group['count'] ) ?></a></strong>
```

### ⚫ XSS — `admin/pages/usergroup.php:408` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -408 +408 @@
+                            // FIX: esc_html( $group['groupid'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input name="usergroup[name]" <?php echo $group['groupid'] === 4 ? 'type="hidden"' : 'type="text"'; ?> value="<?php echo esc_attr( $group['name'] ) ?>" required
```

### ⚫ XSS — `admin/pages/usergroup.php:480` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/usergroup.php
+++ b/admin/pages/usergroup.php
@@ -480 +480 @@
+                                       // FIX: esc_html( $can )   /* or esc_attr / wp_kses_post depending on context */
                                        name="usergroup[cans][<?php echo esc_attr( $can ) ?>]" <?php echo $group['cans'][ $can ] ? 'checked' : '' ?>>
```

### ⚫ XSS — `admin/tools-tabs/debug.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/tools-tabs/debug.php
+++ b/admin/tools-tabs/debug.php
@@ -95 +95 @@
+                                        // FIX: esc_html( $_SERVER['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <td class="wpf-dw-td-value"><?php echo esc_html( $_SERVER['HTTP_USER_AGENT'] ) ?></td>
```

### ⚫ XSS — `blocks/search/render.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/search/render.php
+++ b/blocks/search/render.php
@@ -30 +30 @@
+                   // FIX: esc_html( $_GET['wpfs'] )   /* or esc_attr / wp_kses_post depending on context */
                    value="<?php echo isset( $_GET['wpfs'] ) ? esc_attr( sanitize_text_field( $_GET['wpfs'] ) ) : '' ?>">
```

### ⚫ XSS — `includes/hooks.php:3657` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/hooks.php
+++ b/includes/hooks.php
@@ -3657 +3657 @@
+	            // FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 	            Requests: <?php //print_r(  array_map( 'wpforo_esc_html', $_REQUEST ) ); ?>
```

### ⚫ XSS — `widgets/RecentPosts.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/RecentPosts.php
+++ b/widgets/RecentPosts.php
@@ -110 +110 @@
+                                // FIX: esc_html( $post['body'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <p class="posttext"><?php echo esc_html( wpforo_text( $post['body'], $instance['excerpt_length'], false ) ); ?></p>
```

### ⚫ XSS — `widgets/RecentPosts.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/RecentPosts.php
+++ b/widgets/RecentPosts.php
@@ -157 +157 @@
+                                // FIX: esc_html( $post['body'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <p class="posttext"><?php echo esc_html( wpforo_text( $post['body'], $instance['excerpt_length'], false ) ); ?></p>
```

### ⚫ XSS — `widgets/Search.php:33` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/Search.php
+++ b/widgets/Search.php
@@ -33 +33 @@
+                // FIX: esc_html( $_GET['wpfs'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" placeholder="<?php wpforo_phrase( 'Search...' ) ?>" name="wpfs" class="wpfw-100" value="<?php echo isset( $_GET['wpfs'] ) ? esc_attr( sanitize_text_field( $_GET['wpfs'] ) ) : '' ?>">
```

---

```
======================================
Round Summary

Target:          wpforo
Version:         3.1.4
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      80  FalsePositives(x-verified): 31
Root Cause:      if( $s = wpfval( $_REQUEST, 's' ) ) $args['include'] = WPF()->member->search( $s
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
