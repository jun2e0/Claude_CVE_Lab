# Vulnerability Scan Report — `directorist` v8.8.7

- Generated: 2026-07-24 07:23:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a769533dadd652aa38f52937ddbb12937f58e7782d0c44707785bbbebb7cf885`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 8 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 27 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `includes/classes/class-submission-controller.php:200` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $posted_data)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-submission-controller.php
+++ b/includes/classes/class-submission-controller.php
@@ -200 +200 @@
+// FIX: sanitize_file_name( basename( $filepath ) ) + base-dir containment check
 rename( $filepath, $target_dir . $value );
```

### 🟢 RCE — `includes/helper-functions.php:3786` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $input_data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/helper-functions.php
+++ b/includes/helper-functions.php
@@ -3786 +3786 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitizer ) + allowlist
 return call_user_func( $sanitizer, Helper::maybe_json( $input_data, $return_first_item ) );
```

### 🟢 DESERIALIZE — `includes/helper-functions.php:4870` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $listing_id); second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/helper-functions.php
+++ b/includes/helper-functions.php
@@ -4870 +4870 @@
+// FIX: json_decode($image) OR unserialize($image, ['allowed_classes' => false])
 $image = maybe_unserialize( get_post_meta( $listing_id, '_listing_prv_img', true ) );
```

### 🟢 LFI — `includes/helpers/trait-uri-helper.php:56` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/helpers/trait-uri-helper.php
+++ b/includes/helpers/trait-uri-helper.php
@@ -56 +56 @@
+// FIX: use an allowlist; validate_file($extension_path) and restrict to a known base dir
 include $extension_path;
```

### 🟢 LFI — `includes/helpers/trait-uri-helper.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/helpers/trait-uri-helper.php
+++ b/includes/helpers/trait-uri-helper.php
@@ -69 +69 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 include $file;
```

### 🟢 LFI — `includes/modules/multi-directory-setup/class-ai-builder.php:296` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $fields)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/modules/multi-directory-setup/class-ai-builder.php
+++ b/includes/modules/multi-directory-setup/class-ai-builder.php
@@ -296 +296 @@
+// FIX: use an allowlist; validate_file($directory_config) and restrict to a known base dir
 $directory_config      = json_decode( file_get_contents( $directory_config_file ), 1 );
```

### 🟢 OPEN_REDIRECT — `includes/rest-api/Version2/class-listings-controller.php:285` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/includes/rest-api/Version2/class-listings-controller.php
+++ b/includes/rest-api/Version2/class-listings-controller.php
@@ -285 +285 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 $response->header( 'Location', rest_url( $base . '/' . $listing->ID ) );
```

### 🟢 HEADER_INJECTION — `includes/rest-api/Version2/class-listings-controller.php:285` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/rest-api/Version2/class-listings-controller.php
+++ b/includes/rest-api/Version2/class-listings-controller.php
@@ -285 +285 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header( 'Location', rest_url( $base . '/' . $listing->ID ) );
```

### 🟢 SQLI — `utils/database/schema/schema.php:83` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $from/$to)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/utils/database/schema/schema.php
+++ b/utils/database/schema/schema.php
@@ -83 +83 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query($sql);
```

### 🔵 LFI — `includes/classes/class-user.php:411` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-user.php
+++ b/includes/classes/class-user.php
@@ -411 +411 @@
+            // FIX: use an allowlist; validate_file($users) and restrict to a known base dir
             $users = get_users( [ 'include' => $user_ids ] );
```

### 🔵 LFI — `includes/modules/multi-directory-setup/class-multi-directory-manager.php:555` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/modules/multi-directory-setup/class-multi-directory-manager.php
+++ b/includes/modules/multi-directory-setup/class-multi-directory-manager.php
@@ -555 +555 @@
+        // FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
         $file_contents = file_get_contents( $json_file['tmp_name'] );
```

### ⚪ PATH_TRAVERSAL — `includes/classes/class-add-listing.php:606` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-add-listing.php
+++ b/includes/classes/class-add-listing.php
@@ -606 +606 @@
+                    // FIX: sanitize_file_name( basename( $filepath ) ) + base-dir containment check
                     rename( $filepath, $target_dir . $image );
```

### ⚪ LFI — `includes/classes/class-user.php:357` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-user.php
+++ b/includes/classes/class-user.php
@@ -357 +357 @@
+                    // FIX: use an allowlist; validate_file($users) and restrict to a known base dir
                     $users = get_users( [ 'include' => $user_ids ] );
```

### ⚪ OPEN_REDIRECT — `includes/rest-api/Version1/class-abstract-terms-controller.php:477` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/rest-api/Version1/class-abstract-terms-controller.php
+++ b/includes/rest-api/Version1/class-abstract-terms-controller.php
@@ -477 +477 @@
+        // FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
         $response->header( 'Location', rest_url( $base . '/' . $term->term_id ) );
```

### ⚪ HEADER_INJECTION — `includes/rest-api/Version1/class-abstract-terms-controller.php:477` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/rest-api/Version1/class-abstract-terms-controller.php
+++ b/includes/rest-api/Version1/class-abstract-terms-controller.php
@@ -477 +477 @@
+        // FIX: strip CR/LF and sanitize before header( $response )
         $response->header( 'Location', rest_url( $base . '/' . $term->term_id ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-ajax-handler.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:atbdp_custom_fields_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler custom_field_search() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['bdas_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-ajax-handler.php:124` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:directorist_send_confirmation_email`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler send_confirm_email() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['directorist_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-ajax-handler.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ajaxlogin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax atbdp_ajax_login() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-ajax-handler.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:atbdp_ajax_quick_login`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax atbdp_quick_ajax_login() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-ajax-handler.php:101` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:atbdp_become_author`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax atbdp_become_author() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-extension.php:57` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:atbdp_authenticate_the_customer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax authenticate_the_customer() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-user.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:directorist_register_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler directorist_register_form() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-user.php:51` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:directorist_register_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax directorist_register_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `blocks/templates/login.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/templates/login.php
+++ b/blocks/templates/login.php
@@ -184 +184 @@
+                        // FIX: esc_html( $_POST['user_login'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" class="directorist-form-element" name="user_login" id="reset_user_login" value="<?php echo isset( $_POST['user_login'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) ) : ''; ?>" placeholder="<?php echo esc_attr( $recpass_placeholder ); ?>" required="required" />
```

### ⚫ XSS — `blocks/templates/registration.php:77` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/templates/registration.php
+++ b/blocks/templates/registration.php
@@ -77 +77 @@
+        // FIX: esc_html( $_GET['errors'] )   /* or esc_attr / wp_kses_post depending on context */
         <p style="padding: 20px" class="alert-danger"><?php directorist_icon( 'las la-exclamation-triangle' ); ?> <?php echo wp_kses_post( directorist_get_registration_error_message( sanitize_text_field( wp_unslash( $_GET['errors'] ) ) ) ); ?></p>
```

### ⚫ XSS — `blocks/templates/registration.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/templates/registration.php
+++ b/blocks/templates/registration.php
@@ -85 +85 @@
+                    // FIX: esc_html( $_REQUEST['username'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input id="username" class="directorist-form-element" type="text" name="username" value="<?php echo isset( $_REQUEST['username'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['username'] ) ) ) : ''; ?>" required>
```

### ⚫ XSS — `blocks/templates/registration.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/templates/registration.php
+++ b/blocks/templates/registration.php
@@ -89 +89 @@
+                    // FIX: esc_html( $_REQUEST['email'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input id="email" class="directorist-form-element" type="text" name="email" value="<?php echo isset( $_REQUEST['email'] ) ? esc_attr( sanitize_email( wp_unslash( $_REQUEST['email'] ) ) ) : ''; ?>" required>
```

### ⚫ XSS — `blocks/templates/registration.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/templates/registration.php
+++ b/blocks/templates/registration.php
@@ -106 +106 @@
+                    // FIX: esc_html( $_REQUEST['fname'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input id="fname" class="directorist-form-element" type="text" name="fname" value="<?php echo isset( $_REQUEST['fname'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['fname'] ) ) ) : ''; ?>" <?php echo ( ! empty( $require_fname ) ? 'required' : '' ); ?>>
```

### ⚫ XSS — `blocks/templates/registration.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/templates/registration.php
+++ b/blocks/templates/registration.php
@@ -115 +115 @@
+                    // FIX: esc_html( $_REQUEST['lname'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input class="directorist-form-element" id="lname" type="text" name="lname" value="<?php echo isset( $_REQUEST['lname'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['lname'] ) ) ) : ''; ?>" <?php echo ( ! empty( $require_lname ) ? 'required' : '' ); ?>>
```

### ⚫ XSS — `blocks/templates/registration.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/templates/registration.php
+++ b/blocks/templates/registration.php
@@ -124 +124 @@
+                        // FIX: esc_html( $_REQUEST['website'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input id="website" class="directorist-form-element" type="text" name="website" value="<?php echo isset( $_REQUEST['website'] ) ? esc_url( sanitize_text_field( wp_unslash( $_REQUEST['website'] ) ) ) : ''; ?>" <?php echo ( ! empty( $require_website ) ? 'required' : '' ); ?>>
```

### ⚫ XSS — `blocks/templates/registration.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/blocks/templates/registration.php
+++ b/blocks/templates/registration.php
@@ -133 +133 @@
+                    // FIX: esc_html( $require_bio )   /* or esc_attr / wp_kses_post depending on context */
                     <textarea id="bio" class="directorist-form-element" name="bio" rows="10" <?php echo ( ! empty( $require_bio ) ? 'required' : '' ); ?>><?php echo isset( $_REQUEST['bio'] ) ? esc_textarea( sanitize_text_field( wp_unslash( $_REQUEST['bio'] ) ) ) : ''; ?></textarea>
```

### ⚫ XSS — `includes/classes/class-listing.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-listing.php
+++ b/includes/classes/class-listing.php
@@ -114 +114 @@
+                        // FIX: esc_html( $listing_type )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="<?php echo esc_attr( $listing_type->term_id ); ?>" <?php selected( $listing_type->term_id, $current_v ); ?>><?php echo esc_html( $listing_type->name ); ?></option>
```

### ⚫ XSS — `includes/classes/class-payment-checkout-service.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-payment-checkout-service.php
+++ b/includes/classes/class-payment-checkout-service.php
@@ -136 +136 @@
+            // FIX: esc_html( $_GET['order_id'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order_id" value="' . esc_attr( absint( $_GET['order_id'] ) ) . '">'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ XSS — `includes/classes/class-setup-wizard.php:1021` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-setup-wizard.php
+++ b/includes/classes/class-setup-wizard.php
@@ -1021 +1021 @@
+        // FIX: esc_html( $hide )   /* or esc_attr / wp_kses_post depending on context */
         <body class="atbdp-setup directorist-setup-wizard wp-core-ui<?php echo get_transient( 'directorist_setup_wizard_no_wc' ) ? esc_attr( ' directorist-setup-wizard-activated-wc' ) : '';  ?> <?php echo esc_attr( $hide ); ?>">
```

### ⚫ XSS — `includes/classes/class-setup-wizard.php:1029` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-setup-wizard.php
+++ b/includes/classes/class-setup-wizard.php
@@ -1029 +1029 @@
+                        // FIX: esc_html( $hide )   /* or esc_attr / wp_kses_post depending on context */
                         <ul class="atbdp-setup-steps <?php echo esc_attr( $hide ); ?>">
```

### ⚫ XSS — `includes/classes/class-setup-wizard.php:1059` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-setup-wizard.php
+++ b/includes/classes/class-setup-wizard.php
@@ -1059 +1059 @@
+            // FIX: esc_html( $hide )   /* or esc_attr / wp_kses_post depending on context */
             <!-- <ul class="atbdp-setup-steps <?php echo esc_attr( $hide ); ?>">
```

### ⚫ XSS — `includes/classes/class-setup-wizard.php:1095` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-setup-wizard.php
+++ b/includes/classes/class-setup-wizard.php
@@ -1095 +1095 @@
+        // FIX: esc_html( $introduction_class )   /* or esc_attr / wp_kses_post depending on context */
         echo '<div class="directorist-setup-wizard__step ' . esc_attr( $introduction_class ) . '">';
```

### ⚫ XSS — `includes/model/SearchForm.php:909` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/model/SearchForm.php
+++ b/includes/model/SearchForm.php
@@ -909 +909 @@
+        // FIX: esc_html( $range )   /* or esc_attr / wp_kses_post depending on context */
         printf( '<input type="radio" name="price_range" value="%s"%s>', esc_attr( $range ), esc_attr( $checked ) );
```

### ⚫ XSS — `includes/review/class-comment-form-renderer.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/review/class-comment-form-renderer.php
+++ b/includes/review/class-comment-form-renderer.php
@@ -124 +124 @@
+            // FIX: esc_html( $_REQUEST['cpage'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" value="<?php echo esc_attr( ! empty( $_REQUEST['cpage'] ) ? absint( $_REQUEST['cpage'] ) : 0 ); ?>" name="cpage">
```

### ⚫ XSS — `templates/account/login-registration-form.php:249` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/login-registration-form.php
+++ b/templates/account/login-registration-form.php
@@ -249 +249 @@
+                                    // FIX: esc_html( $_POST['user_login'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="text" class="directorist-mb-15 directorist-form-element" name="user_login" id="reset_user_login" value="<?php echo isset( $_POST['user_login'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) ) : ''; ?>" placeholder="<?php echo esc_attr( $recpass_placeholder ); ?>" required="required" />
```

### ⚫ XSS — `templates/account/login-registration-form.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/login-registration-form.php
+++ b/templates/account/login-registration-form.php
@@ -294 +294 @@
+                            // FIX: esc_html( $_REQUEST['username'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input id="directorist__authentication__signup__username" class="directorist-form-element" type="text" name="username" value="<?php echo isset( $_REQUEST['username'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['username'] ) ) ) : ''; ?>" required>
```

### ⚫ XSS — `templates/account/login-registration-form.php:298` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/login-registration-form.php
+++ b/templates/account/login-registration-form.php
@@ -298 +298 @@
+                            // FIX: esc_html( $_REQUEST['email'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input id="directorist__authentication__signup__email" class="directorist-form-element" type="text" name="email" value="<?php echo isset( $_REQUEST['email'] ) ? esc_attr( sanitize_email( wp_unslash( $_REQUEST['email'] ) ) ) : ''; ?>" required>
```

### ⚫ XSS — `templates/account/login-registration-form.php:315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/login-registration-form.php
+++ b/templates/account/login-registration-form.php
@@ -315 +315 @@
+                            // FIX: esc_html( $_REQUEST['fname'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input id="directorist__authentication__signup__fname" class="directorist-form-element" type="text" name="fname" value="<?php echo isset( $_REQUEST['fname'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['fname'] ) ) ) : ''; ?>" <?php echo ( ! empty( $require_fname ) && 'yes' == $require_fname ? 'required' : '' ); ?>>
```

### ⚫ XSS — `templates/account/login-registration-form.php:324` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/login-registration-form.php
+++ b/templates/account/login-registration-form.php
@@ -324 +324 @@
+                            // FIX: esc_html( $_REQUEST['lname'] )   /* or esc_attr / wp_kses_post depending on context */
                             <input class="directorist-form-element" id="directorist__authentication__signup__lname" type="text" name="lname" value="<?php echo isset( $_REQUEST['lname'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['lname'] ) ) ) : ''; ?>" <?php echo ( ! empty( $require_lname ) && 'yes' == $require_lname ? 'required' : '' ); ?>>
```

### ⚫ XSS — `templates/account/login-registration-form.php:333` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/login-registration-form.php
+++ b/templates/account/login-registration-form.php
@@ -333 +333 @@
+                                // FIX: esc_html( $_REQUEST['website'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <input id="directorist__authentication__signup__website" class="directorist-form-element" type="text" name="website" value="<?php echo isset( $_REQUEST['website'] ) ? esc_url( sanitize_text_field( wp_unslash( $_REQUEST['website'] ) ) ) : ''; ?>" <?php echo ( ! empty( $require_website ) && 'yes' == $require_website ? 'required' : '' ); ?>>
```

### ⚫ XSS — `templates/account/login-registration-form.php:342` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/login-registration-form.php
+++ b/templates/account/login-registration-form.php
@@ -342 +342 @@
+                            // FIX: esc_html( $bio )   /* or esc_attr / wp_kses_post depending on context */
                             <textarea id="directorist__authentication__signup__bio" class="directorist-form-element" name="bio" rows="10" placeholder="<?php echo esc_html( $bio ); ?>" <?php echo ( ! empty( $require_bio ) && 'yes' == $require_bio ? 'required' : '' ); ?>><?php echo isset( $_REQUEST['bio'] ) ? esc_textarea( sanitize_text_field( wp_unslash( $_REQUEST['bio'] ) ) ) : ''; ?></textarea>
```

### ⚫ XSS — `templates/author/listings.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/author/listings.php
+++ b/templates/author/listings.php
@@ -30 +30 @@
+                    // FIX: esc_html( $active_class )   /* or esc_attr / wp_kses_post depending on context */
                     printf( '<a class="directorist-dropdown__links__single %s" href="%s">%s</a>', esc_attr( $active_class ), esc_url( $link ), esc_html( $category->name ) );
```

### ⚫ XSS — `templates/search-form/fields/review.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/search-form/fields/review.php
+++ b/templates/search-form/fields/review.php
@@ -40 +40 @@
+                        // FIX: esc_html( $option['value'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="search_by_rating[]" value="<?php echo esc_attr( $option['value'] ); ?>" id="<?php echo esc_attr( $uniqid ); ?>" <?php checked( ! empty( $_REQUEST['search_by_rating'] ) && in_array( $option['value'], $search_by_rating ) ); ?>>
```

### ⚫ XSS — `templates/search-form/fields/tag.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/search-form/fields/tag.php
+++ b/templates/search-form/fields/tag.php
@@ -47 +47 @@
+                        // FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="in_tag[]" value="<?php echo esc_attr( $term->term_id ); ?>" id="<?php echo esc_attr( $id ); ?>" <?php checked( ! empty( $_REQUEST['in_tag'] ) && in_array( $term->term_id, $in_tag ) ); ?>>
```

### ⚫ XSS — `templates/single/section-contact_listings_owner.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/single/section-contact_listings_owner.php
+++ b/templates/single/section-contact_listings_owner.php
@@ -59 +59 @@
+                // FIX: esc_html( $_GET['preview'] )   /* or esc_attr / wp_kses_post depending on context */
                 <button type="submit" class="directorist-btn directorist-btn-light directorist-btn-md directorist-btn-submit <?php echo esc_attr( ! empty( $_GET['preview'] ) ? 'directorist-btn-disabled' : '' ) ?>"><?php esc_html_e( 'Submit now', 'directorist' ); ?></button>
```

---

```
======================================
Round Summary

Target:          directorist
Version:         8.8.7
Finding:         path_traversal via rename
Status:          likely_true_positive_dataflow
Candidates:      23  FalsePositives(x-verified): 27
Root Cause:      rename( $filepath, $target_dir . $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
