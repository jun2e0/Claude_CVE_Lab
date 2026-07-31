# Vulnerability Scan Report — `customer-reviews-woocommerce` v5.115.0

- Generated: 2026-07-31 03:02:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8c366f0c10573ef394d515196f694488e28f5891cd8da782c944dfcb6b156e8d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 45 |

> Knowledge base has 46 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/reminders/class-cr-admin-menu-reminders.php:222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/reminders/class-cr-admin-menu-reminders.php
+++ b/includes/reminders/class-cr-admin-menu-reminders.php
@@ -222 +222 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce' ), wp_unslash( $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ SSRF — `includes/reviews/class-cr-reviews.php:473` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-reviews.php
+++ b/includes/reviews/class-cr-reviews.php
@@ -473 +473 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = json_decode( wp_remote_retrieve_body( wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', array( 'body' => array( 'secret' => $secret_key, 'response' => $recaptcha ) ) ) ), true );
```

### ⚫ LFI — `includes/import-export/class-cr-import-qna.php:374` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-cr-import-qna.php
+++ b/includes/import-export/class-cr-import-qna.php
@@ -374 +374 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen(
```

### ⚫ LFI — `includes/import-export/class-cr-import-reviews.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/import-export/class-cr-import-reviews.php
+++ b/includes/import-export/class-cr-import-reviews.php
@@ -399 +399 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen(
```

### ⚫ DESERIALIZE — `includes/qna/class-cr-qna.php:361` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/qna/class-cr-qna.php
+++ b/includes/qna/class-cr-qna.php
@@ -361 +361 @@
+// FIX: json_decode($registered_upvoters) OR unserialize($registered_upvoters, ['allowed_classes' => false])
 $registered_upvoters = maybe_unserialize( $registered_upvoters );
```

### ⚫ DESERIALIZE — `includes/qna/class-cr-qna.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/qna/class-cr-qna.php
+++ b/includes/qna/class-cr-qna.php
@@ -386 +386 @@
+// FIX: json_decode($registered_downvoters) OR unserialize($registered_downvoters, ['allowed_classes' => false])
 $registered_downvoters = maybe_unserialize( $registered_downvoters );
```

### ⚫ DESERIALIZE — `includes/qna/class-cr-qna.php:608` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/qna/class-cr-qna.php
+++ b/includes/qna/class-cr-qna.php
@@ -608 +608 @@
+// FIX: json_decode($unregistered_upvoters) OR unserialize($unregistered_upvoters, ['allowed_classes' => false])
 $unregistered_upvoters = maybe_unserialize( $unregistered_upvoters );
```

### ⚫ DESERIALIZE — `includes/qna/class-cr-qna.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/qna/class-cr-qna.php
+++ b/includes/qna/class-cr-qna.php
@@ -634 +634 @@
+// FIX: json_decode($unregistered_downvoters) OR unserialize($unregistered_downvoters, ['allowed_classes' => false])
 $unregistered_downvoters = maybe_unserialize( $unregistered_downvoters );
```

### ⚫ DESERIALIZE — `includes/reviews/class-cr-reviews-media-download.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-reviews-media-download.php
+++ b/includes/reviews/class-cr-reviews-media-download.php
@@ -111 +111 @@
+// FIX: json_decode($downloadURL) OR unserialize($downloadURL, ['allowed_classes' => false])
 $downloadURL = maybe_unserialize( $mediaFile->meta_value );
```

### ⚫ DESERIALIZE — `includes/reviews/class-cr-reviews.php:721` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-reviews.php
+++ b/includes/reviews/class-cr-reviews.php
@@ -721 +721 @@
+// FIX: json_decode($registered_upvoters) OR unserialize($registered_upvoters, ['allowed_classes' => false])
 $registered_upvoters = maybe_unserialize( $registered_upvoters );
```

### ⚫ DESERIALIZE — `includes/reviews/class-cr-reviews.php:746` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-reviews.php
+++ b/includes/reviews/class-cr-reviews.php
@@ -746 +746 @@
+// FIX: json_decode($registered_downvoters) OR unserialize($registered_downvoters, ['allowed_classes' => false])
 $registered_downvoters = maybe_unserialize( $registered_downvoters );
```

### ⚫ DESERIALIZE — `includes/reviews/class-cr-reviews.php:854` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-reviews.php
+++ b/includes/reviews/class-cr-reviews.php
@@ -854 +854 @@
+// FIX: json_decode($unregistered_upvoters) OR unserialize($unregistered_upvoters, ['allowed_classes' => false])
 $unregistered_upvoters = maybe_unserialize( $unregistered_upvoters );
```

### ⚫ DESERIALIZE — `includes/reviews/class-cr-reviews.php:880` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-reviews.php
+++ b/includes/reviews/class-cr-reviews.php
@@ -880 +880 @@
+// FIX: json_decode($unregistered_downvoters) OR unserialize($unregistered_downvoters, ['allowed_classes' => false])
 $unregistered_downvoters = maybe_unserialize( $unregistered_downvoters );
```

### ⚫ LFI — `includes/google/class-cr-product-feed-categories.php:337` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/includes/google/class-cr-product-feed-categories.php
+++ b/includes/google/class-cr-product-feed-categories.php
@@ -337 +337 @@
+// FIX: use an allowlist; validate_file($temp) and restrict to a known base dir
 $temp = file( plugin_dir_path( dirname( dirname( __FILE__ ) ) ) . $this->google_categories_path, FILE_IGNORE_NEW_LINES );
```

### ⚫ LFI — `includes/reviews/class-cr-reviews.php:1486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-reviews.php
+++ b/includes/reviews/class-cr-reviews.php
@@ -1486 +1486 @@
+// FIX: use an allowlist; validate_file($return['message']) and restrict to a known base dir
 $return['message'] = __( 'Error: the file(s) is too large', 'customer-reviews-woocommerce' );
```

### ⚫ FILE_UPLOAD — `includes/blocks/class-cr-all-reviews.php:1421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unauth; ownership/cap-guard=no. 3 engines agree input reaches media_handle_upload, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/blocks/class-cr-all-reviews.php
+++ b/includes/blocks/class-cr-all-reviews.php
@@ -1421 +1421 @@
+					// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 					$attachmentId = media_handle_upload( 'cr_file', $post_id );
```

### ⚫ OPEN_REDIRECT — `includes/qna/class-cr-admin-menu-qna.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/qna/class-cr-admin-menu-qna.php
+++ b/includes/qna/class-cr-admin-menu-qna.php
@@ -175 +175 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 				wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce' ), wp_unslash( $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ SSRF — `includes/qna/class-cr-qna.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, nonce
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 engines agree input reaches wp_remote, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/qna/class-cr-qna.php
+++ b/includes/qna/class-cr-qna.php
@@ -210 +210 @@
+									// FIX: wp_http_validate_url( $captch_response ) + host allowlist before the request
 									$captch_response = json_decode( wp_remote_retrieve_body( wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', array( 'body' => array( 'secret' => $secret_key, 'response' => $_POST['cptcha'], 'remoteip' => $_SERVER['REMOTE_ADDR'] ) ) ) ), true );
```

### ⚫ OPEN_REDIRECT — `includes/reviews/class-cr-admin-menu-reviews.php:214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-admin-menu-reviews.php
+++ b/includes/reviews/class-cr-admin-menu-reviews.php
@@ -214 +214 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 				wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce' ), wp_unslash( $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ FILE_UPLOAD — `includes/reviews/class-cr-reviews-media-meta-box.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 engines agree input reaches media_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-reviews-media-meta-box.php
+++ b/includes/reviews/class-cr-reviews-media-meta-box.php
@@ -182 +182 @@
+							// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 							$attachmentId = media_handle_upload( $file_id, $_POST['post_id'] );
```

### ⚫ FILE_UPLOAD — `includes/reviews/class-cr-reviews.php:1501` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 engines agree input reaches media_handle_upload, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-reviews.php
+++ b/includes/reviews/class-cr-reviews.php
@@ -1501 +1501 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$attachmentId = media_handle_upload( 'cr_file', $post_id );
```

### ⚫ OPEN_REDIRECT — `includes/tags/cr-tags-page.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/tags/cr-tags-page.php
+++ b/includes/tags/cr-tags-page.php
@@ -232 +232 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $location, home_url() ) )
 	wp_redirect( apply_filters( 'redirect_term_location', $location, $tax ) );
```

### ⚫ XSS — `includes/tags/cr-tags-page.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/tags/cr-tags-page.php
+++ b/includes/tags/cr-tags-page.php
@@ -353 +353 @@
+// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 <div id="message" class="<?php echo $class; ?> notice is-dismissible"><p><?php echo $message; ?></p></div>
```

### ⚫ XSS — `includes/reviews/class-cr-reviews.php:190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-reviews.php
+++ b/includes/reviews/class-cr-reviews.php
@@ -190 +190 @@
+					// FIX: esc_html( $post_id )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<br/>' . sprintf( __( 'Go back to: %s', 'customer-reviews-woocommerce' ), '<a href="' . get_permalink( $post_id ) . '">' . get_the_title( $post_id ) . '</a>' );
```

### ⚫ SQLI — `includes/qna/class-cr-admin-menu-qna.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/qna/class-cr-admin-menu-qna.php
+++ b/includes/qna/class-cr-admin-menu-qna.php
@@ -65 +65 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $comment_ids )   /* never interpolate raw */
 					$comment_ids    = $wpdb->get_col( $wpdb->prepare( "SELECT comment_ID FROM $wpdb->comments WHERE comment_approved = %s AND %s > comment_date_gmt", $comment_status, $delete_time ) );
```

### ⚫ XSS — `includes/qna/cr-qna-admin-page.php:118` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/qna/cr-qna-admin-page.php
+++ b/includes/qna/cr-qna-admin-page.php
@@ -118 +118 @@
+            // FIX: esc_html( $_REQUEST['paged'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="paged" value="<?php echo esc_attr( absint( $_REQUEST['paged'] ) ); ?>" />
```

### ⚫ SQLI — `includes/reminders/class-cr-local-forms-ajax.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/reminders/class-cr-local-forms-ajax.php
+++ b/includes/reminders/class-cr-local-forms-ajax.php
@@ -42 +42 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 					$record = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM `$table_name` WHERE `formId` = %s", $_POST['formId'] ) );
```

### ⚫ SQLI — `includes/reminders/class-cr-local-forms-ajax.php:214` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/reminders/class-cr-local-forms-ajax.php
+++ b/includes/reminders/class-cr-local-forms-ajax.php
@@ -214 +214 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 			$record = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM `$table_name` WHERE `formId` = %s", $form_id ) );
```

### ⚫ XSS — `includes/reminders/class-cr-local-forms-ajax.php:356` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/reminders/class-cr-local-forms-ajax.php
+++ b/includes/reminders/class-cr-local-forms-ajax.php
@@ -356 +356 @@
+							// FIX: esc_html( $form_id )   /* or esc_attr / wp_kses_post depending on context */
 							data-formid="<?php echo esc_attr( $form_id ); ?>"
```

### ⚫ SQLI — `includes/reviews/class-cr-admin-menu-reviews.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/reviews/class-cr-admin-menu-reviews.php
+++ b/includes/reviews/class-cr-admin-menu-reviews.php
@@ -95 +95 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $comment_ids )   /* never interpolate raw */
 					$comment_ids    = $wpdb->get_col( $wpdb->prepare( "SELECT comment_ID FROM $wpdb->comments WHERE comment_approved = %s AND %s > comment_date_gmt", $comment_status, $delete_time ) );
```

### ⚫ XSS — `includes/tags/cr-tags-page.php:346` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/tags/cr-tags-page.php
+++ b/includes/tags/cr-tags-page.php
@@ -346 +346 @@
+	// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 	printf( '<span class="subtitle">' . __( 'Search results for &#8220;%s&#8221;' ) . '</span>', esc_html( wp_unslash( $_REQUEST['s'] ) ) );
```

### ⚫ XSS — `templates/all-reviews-admin-page.php:142` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/all-reviews-admin-page.php
+++ b/templates/all-reviews-admin-page.php
@@ -142 +142 @@
+						// FIX: esc_html( $_REQUEST['paged'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="paged" value="<?php echo esc_attr( absint( $_REQUEST['paged'] ) ); ?>" />
```

### ⚫ XSS — `templates/reminders-admin-page.php:75` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/reminders-admin-page.php
+++ b/templates/reminders-admin-page.php
@@ -75 +75 @@
+            // FIX: esc_html( $_REQUEST['paged'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="paged" value="<?php echo esc_attr( absint( $_REQUEST['paged'] ) ); ?>" />
```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/blocks/class-cr-all-reviews.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:cr_delete_media`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler delete_media_files() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/blocks/class-cr-all-reviews.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:cr_upload_media`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax upload_media_files() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/reminders/class-cr-local-forms-ajax.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:cr_local_forms_submit`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler submit_form() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/reminders/class-cr-local-forms-ajax.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:cr_local_forms_upload_media`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler upload_media() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/reminders/class-cr-local-forms-ajax.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:cr_local_forms_delete_media`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler delete_media() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/reminders/class-cr-local-forms-ajax.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:cr_local_forms_submit`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax submit_form() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/reminders/class-cr-local-forms-ajax.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:cr_local_forms_upload_media`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax upload_media() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/reviews/class-cr-reviews.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unauth-ajax:cr_delete_local_images_frontend`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. unauth-ajax handler new_ajax_delete() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['cr-upload-images-delete'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/reviews/class-cr-reviews.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:cr_upload_local_images_frontend`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax new_ajax_upload() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/settings/class-cr-admin-menu-settings.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:cr_settings_hide_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax hide_banner() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/settings/class-cr-admin.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:ivole_dismiss_activated_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax dismiss_activated_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/settings/class-cr-admin.php:19` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:ivole_dismiss_updated_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax dismiss_updated_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          customer-reviews-woocommerce
Version:         5.115.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 45
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
