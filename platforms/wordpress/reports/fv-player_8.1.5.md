# Vulnerability Scan Report — `fv-player` v8.1.5

- Generated: 2026-07-28 01:51:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2c160429f467bda1a42e1c75eee2efe82456b374958f4efa5be47eefbda3b7a6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 7 |
| ⚫ likely_false_positive | 13 |

## Findings (candidates / confirmed)

### 🟡 FILE_UPLOAD — `controller/editor.php:527` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/controller/editor.php
+++ b/controller/editor.php
@@ -527 +527 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $file_return = wp_handle_sideload( $file, array( 'test_form' => false ) );
```

### 🟡 SSRF — `models/checker.php:162` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/models/checker.php
+++ b/models/checker.php
@@ -162 +162 @@
+// FIX: wp_http_validate_url( $res ) + host allowlist before the request
 $res = wp_remote_get( $remotefilename_encoded, array(
```

### 🟡 SSRF — `models/checker.php:249` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/models/checker.php
+++ b/models/checker.php
@@ -249 +249 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get(
```

### 🟡 SSRF — `models/checker.php:329` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/models/checker.php
+++ b/models/checker.php
@@ -329 +329 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_get(
```

### 🟡 DESERIALIZE — `models/email-subscription.php:619` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/models/email-subscription.php
+++ b/models/email-subscription.php
@@ -619 +619 @@
+// FIX: json_decode($tmp) OR unserialize($tmp, ['allowed_classes' => false])
 $tmp = unserialize($row->error);
```

### 🟢 XSS — `controller/s3-upload.php:276` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/controller/s3-upload.php
+++ b/controller/s3-upload.php
@@ -276 +276 @@
+// FIX: esc_html( $ThisFileInfo )   /* or esc_attr / wp_kses_post depending on context */
 error_log('validate_file_upload: getID3 analysis: ' . print_r($ThisFileInfo, true));
```

### 🟢 XSS — `models/db.php:2039` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/models/db.php
+++ b/models/db.php
@@ -2039 +2039 @@
+// FIX: esc_html( $id_player )   /* or esc_attr / wp_kses_post depending on context */
 die( (string) $id_player );
```

### 🟢 XSS — `models/system-info.php:192` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/models/system-info.php
+++ b/models/system-info.php
@@ -192 +192 @@
+// FIX: esc_html( $conf )   /* or esc_attr / wp_kses_post depending on context */
 print_r( $conf );
```

### 🔵 PATH_TRAVERSAL — `controller/s3-upload.php:413` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controller/s3-upload.php
+++ b/controller/s3-upload.php
@@ -413 +413 @@
+    // FIX: sanitize_file_name( basename( $uploaded_file['tmp_name'] ) ) + base-dir containment check
     unlink( $uploaded_file['tmp_name'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `controller/backend.php:111` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fv_wp_flowplayer_check_template`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax fv_wp_flowplayer_check_template() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controller/backend.php:658` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:flowplayer_conversion_script`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax flowplayer_conversion_script() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controller/frontend.php:1363` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fv_player_save_audio_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fv_player_save_audio_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `controller/settings.php:303` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fv_foliopress_ajax_pointers`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax fv_wp_flowplayer_pointers_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `models/email-subscription.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fv_wp_flowplayer_email_signup`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler email_signup() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fv_player_email_signup'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `models/email-subscription.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fv_wp_flowplayer_email_signup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax email_signup() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `models/email-subscription.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fv_player_email_subscription_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/mailchimp-api/src/Webhook.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/mailchimp-api/src/Webhook.php
+++ b/includes/mailchimp-api/src/Webhook.php
@@ -41 +41 @@
+				// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 				$input = file_get_contents("php://input");
```

### ⚫ XSS — `models/cdn.class.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/models/cdn.class.php
+++ b/models/cdn.class.php
@@ -52 +52 @@
+        // FIX: esc_html( $_POST['sources'] )   /* or esc_attr / wp_kses_post depending on context */
         echo wp_json_encode($_POST['sources']);
```

### ⚫ LFI — `models/class.fv-player-bunny_stream.php:451` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/models/class.fv-player-bunny_stream.php
+++ b/models/class.fv-player-bunny_stream.php
@@ -451 +451 @@
+      // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
       $body = file_get_contents( "php://input" );
```

### ⚫ LFI — `models/db.php:1033` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/models/db.php
+++ b/models/db.php
@@ -1033 +1033 @@
+    // FIX: use an allowlist; validate_file($json_post) and restrict to a known base dir
     $json_post = file_get_contents( 'php://input' );
```

### ⚫ XSS — `controller/backend.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/controller/backend.php
+++ b/controller/backend.php
@@ -101 +101 @@
+  // FIX: esc_html( $_POST['plugin'] )   /* or esc_attr / wp_kses_post depending on context */
   echo "<FVFLOWPLAYER>".wp_json_encode( array( 'message' => 'Success!', 'plugin' => esc_html( sanitize_textarea_field( $_POST['plugin'] ) ) ) )."</FVFLOWPLAYER>";
```

### ⚫ SQLI — `models/email-subscription.php:554` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/email-subscription.php
+++ b/models/email-subscription.php
@@ -554 +554 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
     $count = $wpdb->get_var( $wpdb->prepare("SELECT COUNT(*) FROM ".$wpdb->prefix."fv_player_emails WHERE email = %s AND id_list = %s", sanitize_email( $_POST['email'] ), intval($list_id) ) );
```

### ⚫ XSS — `models/list-table.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/list-table.php
+++ b/models/list-table.php
@@ -48 +48 @@
+      // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
       echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_text_field( $_REQUEST['orderby'] ) ) . '" />';
```

### ⚫ XSS — `models/list-table.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/list-table.php
+++ b/models/list-table.php
@@ -50 +50 @@
+      // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
       echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_text_field( $_REQUEST['order'] ) ) . '" />';
```

### ⚫ XSS — `models/system-info.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/system-info.php
+++ b/models/system-info.php
@@ -87 +87 @@
+// FIX: esc_html( $_SERVER['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
 Browser:                  <?php echo isset($_SERVER['HTTP_USER_AGENT']) ? esc_attr( sanitize_textarea_field( $_SERVER['HTTP_USER_AGENT'] ) ) : 'none'; ?>
```

### ⚫ XSS — `models/video-encoder/class.fv-player-encoder-list-table.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/video-encoder/class.fv-player-encoder-list-table.php
+++ b/models/video-encoder/class.fv-player-encoder-list-table.php
@@ -97 +97 @@
+      // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
       echo '<input type="hidden" name="orderby" value="' . esc_attr( sanitize_key( $_REQUEST['orderby'] ) ) . '" />';
```

### ⚫ XSS — `models/video-encoder/class.fv-player-encoder-list-table.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/video-encoder/class.fv-player-encoder-list-table.php
+++ b/models/video-encoder/class.fv-player-encoder-list-table.php
@@ -99 +99 @@
+      // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
       echo '<input type="hidden" name="order" value="' . esc_attr( sanitize_key( $_REQUEST['order'] ) ) . '" />';
```

### ⚫ SQLI — `models/video-encoder/class.fv-player-encoder-list-table.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/models/video-encoder/class.fv-player-encoder-list-table.php
+++ b/models/video-encoder/class.fv-player-encoder-list-table.php
@@ -285 +285 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
       $this->total_items = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM `{$wpdb->prefix}fv_player_encoding_jobs` WHERE type = %s AND source LIKE %s", $this->encoder_id, '%' . $wpdb->esc_like( sanitize_text_field( $_GET['s'] ) ) . '%' ) );
```

### ⚫ XSS — `view/video-ad-stats.php:78` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/view/video-ad-stats.php
+++ b/view/video-ad-stats.php
@@ -78 +78 @@
+            // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
             echo '<option value="' . esc_attr( $key ) . '" '.( isset($_REQUEST['stats_range']) && sanitize_key( $_REQUEST['stats_range'] ) == $key ? 'selected' : '' ) . ' ' . ( $value['disabled'] ? 'disabled' : '' ) . '>'.$value['value'].'</option>';
```

---

```
======================================
Round Summary

Target:          fv-player
Version:         8.1.5
Finding:         file_upload via rt-wp-file-upload
Status:          likely_true_positive_semgrep
Candidates:      16  FalsePositives(x-verified): 13
Root Cause:      $file_return = wp_handle_sideload( $file, array( 'test_form' => false ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
