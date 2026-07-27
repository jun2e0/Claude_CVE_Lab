# Vulnerability Scan Report — `essential-real-estate` v5.3.3

- Generated: 2026-07-27 09:59:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `85836f0615de208b89b83eff050073cbb921055682aa20dc5616fa66140ed799`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 10 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 53 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-ere-shortcodes.php:708` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ere-shortcodes.php
+++ b/includes/class-ere-shortcodes.php
@@ -708 +708 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo ere_do_shortcode( 'ere_property_gallery', array(
```

### 🟡 XSS — `includes/class-ere-shortcodes.php:748` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ere-shortcodes.php
+++ b/includes/class-ere-shortcodes.php
@@ -748 +748 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo ere_do_shortcode( 'ere_property_featured', array(
```

### 🟡 XSS — `includes/class-ere-shortcodes.php:797` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ere-shortcodes.php
+++ b/includes/class-ere-shortcodes.php
@@ -797 +797 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo ere_do_shortcode( 'ere_property', array(
```

### 🟡 XSS — `includes/class-ere-shortcodes.php:838` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-ere-shortcodes.php
+++ b/includes/class-ere-shortcodes.php
@@ -838 +838 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo ere_do_shortcode( 'ere_agent', array(
```

### 🟡 XSS — `includes/shortcodes/class-ere-shortcodes.php:235` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/class-ere-shortcodes.php
+++ b/includes/shortcodes/class-ere-shortcodes.php
@@ -235 +235 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo ere_do_shortcode( 'ere_property_gallery', array(
```

### 🟡 XSS — `includes/shortcodes/class-ere-shortcodes.php:269` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/class-ere-shortcodes.php
+++ b/includes/shortcodes/class-ere-shortcodes.php
@@ -269 +269 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo ere_do_shortcode( 'ere_property_featured', array(
```

### 🟡 XSS — `includes/shortcodes/class-ere-shortcodes.php:313` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/class-ere-shortcodes.php
+++ b/includes/shortcodes/class-ere-shortcodes.php
@@ -313 +313 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo ere_do_shortcode( 'ere_property', array(
```

### 🟡 XSS — `includes/shortcodes/class-ere-shortcodes.php:347` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/shortcodes/class-ere-shortcodes.php
+++ b/includes/shortcodes/class-ere-shortcodes.php
@@ -347 +347 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo ere_do_shortcode( 'ere_agent', array(
```

### 🟡 XSS — `lib/smart-framework/inc/admin-ajax.class.php:36` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/smart-framework/inc/admin-ajax.class.php
+++ b/lib/smart-framework/inc/admin-ajax.class.php
@@ -36 +36 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 echo GSF()->helper()->getAttachmentIdByUrl($url);
```

### 🟡 XSS — `public/templates/property/search-fields/property_size.php:34` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_size.php
+++ b/public/templates/property/search-fields/property_size.php
@@ -34 +34 @@
+// FIX: esc_html( $min_area_change )   /* or esc_attr / wp_kses_post depending on context */
 class="min-value"><?php echo ere_get_format_number($min_area_change) ?></span> - <span
```

### 🟢 RCE — `includes/ere-core-functions.php:85` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/includes/ere-core-functions.php
+++ b/includes/ere-core-functions.php
@@ -85 +85 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $args ) + allowlist
 extract( $args ); // @codingStandardsIgnoreLine
```

### 🟢 FILE_UPLOAD — `public/partials/account/class-ere-profile.php:55` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/public/partials/account/class-ere-profile.php
+++ b/public/partials/account/class-ere-profile.php
@@ -55 +55 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment($attachment_details, $uploaded_image['file']);
```

### 🟢 FILE_UPLOAD — `public/partials/property/class-ere-property.php:206` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/public/partials/property/class-ere-property.php
+++ b/public/partials/property/class-ere-property.php
@@ -206 +206 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment($attachment_details, $uploaded_image['file']);
```

### 🟢 FILE_UPLOAD — `public/partials/property/class-ere-property.php:274` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/public/partials/property/class-ere-property.php
+++ b/public/partials/property/class-ere-property.php
@@ -274 +274 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment($attachment_details, $uploaded_image['file']);
```

### 🔵 FILE_UPLOAD — `public/partials/account/class-ere-profile.php:41` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/partials/account/class-ere-profile.php
+++ b/public/partials/account/class-ere-profile.php
@@ -41 +41 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $uploaded_image = wp_handle_upload($submitted_file, array('test_form' => false));
```

### 🔵 FILE_UPLOAD — `public/partials/property/class-ere-property.php:193` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/partials/property/class-ere-property.php
+++ b/public/partials/property/class-ere-property.php
@@ -193 +193 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $uploaded_image = wp_handle_upload($submitted_file, array('test_form' => false));
```

### 🔵 FILE_UPLOAD — `public/partials/property/class-ere-property.php:259` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/public/partials/property/class-ere-property.php
+++ b/public/partials/property/class-ere-property.php
@@ -259 +259 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $uploaded_image = wp_handle_upload($submitted_file, array('test_form' => false));
```

### ⚪ XSS — `public/partials/property/class-ere-property.php:892` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/property/class-ere-property.php
+++ b/public/partials/property/class-ere-property.php
@@ -892 +892 @@
+            // FIX: esc_html( $property_id )   /* or esc_attr / wp_kses_post depending on context */
             ere_get_template('property/property-print.php', array('property_id' => $property_id, 'isRTL' => $isRTL));
```

### ⚪ XSS — `public/templates/archive-property/actions/status.php:26` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/templates/archive-property/actions/status.php
+++ b/public/templates/archive-property/actions/status.php
@@ -26 +26 @@
+        // FIX: esc_html( $request_status )   /* or esc_attr / wp_kses_post depending on context */
         <li class="<?php echo ($request_status === '' ? 'active' : '')?>">
```

## Cross-verified false positives

### ⚫ SSRF — `includes/class-ere-captcha.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-ere-captcha.php
+++ b/includes/class-ere-captcha.php
@@ -130 +130 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_get("https://www.google.com/recaptcha/api/siteverify?secret=". $captcha_secret_key ."&response=". ere_clean(wp_unslash($_POST['g-recaptcha-response'])));
```

### ⚫ XSS — `public/templates/property/search-fields/property_price.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_price.php
+++ b/public/templates/property/search-fields/property_price.php
@@ -63 +63 @@
+                    // FIX: esc_html( $request_min_price )   /* or esc_attr / wp_kses_post depending on context */
                     <option <?php selected($request_min_price,$n) ?> value="<?php echo esc_attr($n)?>"><?php echo ere_get_format_money_search_field($n) ?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_price.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_price.php
+++ b/public/templates/property/search-fields/property_price.php
@@ -79 +79 @@
+                    // FIX: esc_html( $request_max_price )   /* or esc_attr / wp_kses_post depending on context */
                     <option <?php selected($request_max_price,$n) ?> value="<?php echo esc_attr($n)?>"><?php echo ere_get_format_money_search_field($n) ?></option>
```

### ⚫ XSS — `public/partials/account/class-ere-login-register.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/account/class-ere-login-register.php
+++ b/public/partials/account/class-ere-login-register.php
@@ -162 +162 @@
+// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode( array( 'success' => false, 'message' => $user_id ) );
```

### ⚫ XSS — `public/partials/account/class-ere-login-register.php:241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/account/class-ere-login-register.php
+++ b/public/partials/account/class-ere-login-register.php
@@ -241 +241 @@
+// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(array( 'success' => false, 'message' => $key ) );
```

### ⚫ XSS — `public/partials/property/class-ere-search.php:303` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/partials/property/class-ere-search.php
+++ b/public/partials/property/class-ere-search.php
@@ -303 +303 @@
+// FIX: esc_html( $properties )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(array('success' => true, 'properties' => $properties, 'property_html' => $property_html,'total_post'=>$total_post));
```

### ⚫ PATH_TRAVERSAL — `lib/smart-framework/core/fonts/fonts.class.php:624` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/smart-framework/core/fonts/fonts.class.php
+++ b/lib/smart-framework/core/fonts/fonts.class.php
@@ -624 +624 @@
+// FIX: sanitize_file_name( basename( $zip_path ) ) + base-dir containment check
 unlink($zip_path);
```

### ⚫ PATH_TRAVERSAL — `lib/smart-framework/core/fonts/fonts.class.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/smart-framework/core/fonts/fonts.class.php
+++ b/lib/smart-framework/core/fonts/fonts.class.php
@@ -634 +634 @@
+// FIX: sanitize_file_name( basename( $zip_path ) ) + base-dir containment check
 unlink($zip_path);
```

### ⚫ PATH_TRAVERSAL — `lib/smart-framework/core/fonts/fonts.class.php:646` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/lib/smart-framework/core/fonts/fonts.class.php
+++ b/lib/smart-framework/core/fonts/fonts.class.php
@@ -646 +646 @@
+// FIX: sanitize_file_name( basename( $zip_path ) ) + base-dir containment check
 unlink($zip_path);
```

### ⚫ FILE_UPLOAD — `lib/smart-framework/core/fonts/fonts.class.php:571` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/lib/smart-framework/core/fonts/fonts.class.php
+++ b/lib/smart-framework/core/fonts/fonts.class.php
@@ -571 +571 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $upload = wp_handle_upload($file, [
```

### ⚫ XSS — `admin/class-ere-admin-invoice.php:208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-invoice.php
+++ b/admin/class-ere-admin-invoice.php
@@ -208 +208 @@
+                        // FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
                         <option <?php selected($k,$current_v) ?> value="<?php echo esc_attr($k)?>"><?php echo esc_html($v)?></option>
```

### ⚫ XSS — `admin/class-ere-admin-invoice.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-invoice.php
+++ b/admin/class-ere-admin-invoice.php
@@ -224 +224 @@
+                        // FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
                         <option <?php selected($k,$current_v) ?> value="<?php echo esc_attr($k)?>"><?php echo esc_html($v)?></option>
```

### ⚫ XSS — `admin/class-ere-admin-invoice.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-invoice.php
+++ b/admin/class-ere-admin-invoice.php
@@ -240 +240 @@
+                        // FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
                         <option <?php selected($k,$current_v) ?> value="<?php echo esc_attr($k)?>"><?php echo esc_html($v)?></option>
```

### ⚫ XSS — `admin/class-ere-admin-invoice.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-invoice.php
+++ b/admin/class-ere-admin-invoice.php
@@ -245 +245 @@
+				       // FIX: esc_html( $invoice_user )   /* or esc_attr / wp_kses_post depending on context */
 				       name="invoice_user" value="<?php echo esc_attr( $invoice_user ); ?>">
```

### ⚫ XSS — `admin/class-ere-admin-property.php:420` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-property.php
+++ b/admin/class-ere-admin-property.php
@@ -420 +420 @@
+				       // FIX: esc_html( $property_author )   /* or esc_attr / wp_kses_post depending on context */
 				       name="property_author" value="<?php echo esc_attr( $property_author ); ?>">
```

### ⚫ XSS — `admin/class-ere-admin-property.php:422` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-property.php
+++ b/admin/class-ere-admin-property.php
@@ -422 +422 @@
+				       // FIX: esc_html( $property_identity )   /* or esc_attr / wp_kses_post depending on context */
 				       name="property_identity" value="<?php echo esc_attr( $property_identity ); ?>">
```

### ⚫ XSS — `admin/class-ere-admin-setup-metaboxes.php:688` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-setup-metaboxes.php
+++ b/admin/class-ere-admin-setup-metaboxes.php
@@ -688 +688 @@
+						// FIX: esc_html( $property_country )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option ' . selected( $property_country, $key, false ) . ' value="' . esc_attr( $key ) . '">' . esc_html( $country ) . '</option>';
```

### ⚫ XSS — `admin/class-ere-admin-trans-log.php:168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-trans-log.php
+++ b/admin/class-ere-admin-trans-log.php
@@ -168 +168 @@
+						// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $k ) ?>" <?php selected( $k, $current_v ) ?>><?php echo esc_html( $v ) ?></option>
```

### ⚫ XSS — `admin/class-ere-admin-trans-log.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-trans-log.php
+++ b/admin/class-ere-admin-trans-log.php
@@ -185 +185 @@
+						// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $k ) ?>" <?php selected( $k, $current_v ) ?>><?php echo esc_html( $v ) ?></option>
```

### ⚫ XSS — `admin/class-ere-admin-trans-log.php:202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-trans-log.php
+++ b/admin/class-ere-admin-trans-log.php
@@ -202 +202 @@
+						// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $k ) ?>" <?php selected( $k, $current_v ) ?>><?php echo esc_html( $v ) ?></option>
```

### ⚫ XSS — `admin/class-ere-admin-trans-log.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-trans-log.php
+++ b/admin/class-ere-admin-trans-log.php
@@ -210 +210 @@
+				       // FIX: esc_html( $trans_log_user )   /* or esc_attr / wp_kses_post depending on context */
 				       name="trans_log_user" value="<?php echo esc_attr( $trans_log_user ); ?>">
```

### ⚫ XSS — `admin/class-ere-admin-user-package.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-ere-admin-user-package.php
+++ b/admin/class-ere-admin-user-package.php
@@ -120 +120 @@
+				       // FIX: esc_html( $package_user )   /* or esc_attr / wp_kses_post depending on context */
 				       name="package_user" value="<?php echo esc_attr( $package_user ); ?>">
```

### ⚫ XSS — `public/partials/invoice/class-ere-invoice.php:230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/invoice/class-ere-invoice.php
+++ b/public/partials/invoice/class-ere-invoice.php
@@ -230 +230 @@
+            // FIX: esc_html( $invoice_id )   /* or esc_attr / wp_kses_post depending on context */
             ere_get_template( 'invoice/invoice-print.php', array('invoice_id'=>intval($invoice_id), 'isRTL'=>$isRTL));
```

### ⚫ SQLI — `public/partials/property/class-ere-property.php:1167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/partials/property/class-ere-property.php
+++ b/public/partials/property/class-ere-property.php
@@ -1167 +1167 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $my_review )   /* never interpolate raw */
             $my_review = $wpdb->get_row($wpdb->prepare("SELECT * FROM $wpdb->comments as comment INNER JOIN $wpdb->commentmeta AS meta WHERE comment.comment_post_ID = %d AND comment.user_id = %d  AND meta.meta_key = 'property_rating' AND meta.comment_id = comment.comment_ID ORDER BY comment.comment_ID DESC",$property_id,$user_id));
```

### ⚫ XSS — `public/templates/archive-agent/actions/search.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/archive-agent/actions/search.php
+++ b/public/templates/archive-agent/actions/search.php
@@ -11 +11 @@
+            // FIX: esc_html( $keyword )   /* or esc_attr / wp_kses_post depending on context */
             <input type="search" class="form-control" value="<?php echo esc_attr($keyword)?>" name="agent_name" placeholder="<?php echo esc_attr__( 'Search...', 'essential-real-estate' ); ?>">
```

### ⚫ XSS — `public/templates/archive-property/actions/status.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/archive-property/actions/status.php
+++ b/public/templates/archive-property/actions/status.php
@@ -35 +35 @@
+            // FIX: esc_html( $request_status )   /* or esc_attr / wp_kses_post depending on context */
             <li class="<?php echo esc_attr($request_status === $status->slug ? 'active' : '')?>">
```

### ⚫ XSS — `public/templates/global/save-search-modal.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/global/save-search-modal.php
+++ b/public/templates/global/save-search-modal.php
@@ -35 +35 @@
+						// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="hidden" name="ere_url" value="<?php echo esc_url( sanitize_url($_SERVER['REQUEST_URI']) ) ?>">
```

### ⚫ XSS — `public/templates/property/my-property/search.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/my-property/search.php
+++ b/public/templates/property/my-property/search.php
@@ -28 +28 @@
+                       // FIX: esc_html( $property_identity )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo esc_attr($property_identity); ?>"
```

### ⚫ XSS — `public/templates/property/my-property/search.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/my-property/search.php
+++ b/public/templates/property/my-property/search.php
@@ -37 +37 @@
+                       // FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
                        value="<?php echo esc_attr($title); ?>"
```

### ⚫ XSS — `public/templates/property/search-fields/custom-fields/select.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/custom-fields/select.php
+++ b/public/templates/property/search-fields/custom-fields/select.php
@@ -44 +44 @@
+	// FIX: esc_html( $name )   /* or esc_attr / wp_kses_post depending on context */
 	<select name="<?php echo esc_attr($name)?>" class="<?php echo esc_attr($input_class)?>" title="<?php echo esc_attr($label)?>" data-selected="<?php echo esc_attr($value); ?>" data-default-value="">
```

### ⚫ XSS — `public/templates/property/search-fields/custom-fields/select.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/custom-fields/select.php
+++ b/public/templates/property/search-fields/custom-fields/select.php
@@ -45 +45 @@
+		// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 		<option <?php selected($value,'') ?> value=""><?php echo esc_html($label)?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/custom-fields/select.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/custom-fields/select.php
+++ b/public/templates/property/search-fields/custom-fields/select.php
@@ -47 +47 @@
+			// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 			<option <?php selected($value,$v) ?> value="<?php echo esc_attr($v)?>"><?php echo esc_html($v)?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/custom-fields/text.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/custom-fields/text.php
+++ b/public/templates/property/search-fields/custom-fields/text.php
@@ -34 +34 @@
+	// FIX: esc_html( $input_class )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="text" class="<?php echo esc_attr($input_class)?>" data-default-value="" value="<?php echo esc_attr($value); ?>" name="<?php echo esc_attr($name)?>" placeholder="<?php echo esc_attr($label)?>">
```

### ⚫ XSS — `public/templates/property/search-fields/keyword.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/keyword.php
+++ b/public/templates/property/search-fields/keyword.php
@@ -27 +27 @@
+	// FIX: esc_html( $request_keyword )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="text" class="form-control search-field" data-default-value="" value="<?php echo esc_attr($request_keyword); ?>" name="keyword" placeholder="<?php echo esc_attr($keyword_placeholder)?>">
```

### ⚫ XSS — `public/templates/property/search-fields/property_address.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_address.php
+++ b/public/templates/property/search-fields/property_address.php
@@ -13 +13 @@
+           // FIX: esc_html( $request_address )   /* or esc_attr / wp_kses_post depending on context */
            value="<?php echo esc_attr($request_address); ?>"
```

### ⚫ XSS — `public/templates/property/search-fields/property_bathrooms.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_bathrooms.php
+++ b/public/templates/property/search-fields/property_bathrooms.php
@@ -20 +20 @@
+			    // FIX: esc_html( $request_bathrooms )   /* or esc_attr / wp_kses_post depending on context */
 			    <option <?php selected($request_bathrooms,$n) ?> value="<?php echo esc_attr($n)?>"><?php echo esc_html($n)?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_bedrooms.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_bedrooms.php
+++ b/public/templates/property/search-fields/property_bedrooms.php
@@ -21 +21 @@
+			    // FIX: esc_html( $request_bedrooms )   /* or esc_attr / wp_kses_post depending on context */
 			    <option <?php selected($request_bedrooms,$n) ?> value="<?php echo esc_attr($n)?>"><?php echo esc_html($n)?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_city.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_city.php
+++ b/public/templates/property/search-fields/property_city.php
@@ -12 +12 @@
+    // FIX: esc_html( $request_city )   /* or esc_attr / wp_kses_post depending on context */
     <select name="city" class="ere-property-city-ajax search-field form-control" title="<?php esc_attr_e('Cities', 'essential-real-estate'); ?>" data-selected="<?php echo esc_attr($request_city); ?>" data-default-value="">
```

### ⚫ XSS — `public/templates/property/search-fields/property_country.php:12` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_country.php
+++ b/public/templates/property/search-fields/property_country.php
@@ -12 +12 @@
+    // FIX: esc_html( $request_country )   /* or esc_attr / wp_kses_post depending on context */
     <select name="country" class="ere-property-country-ajax search-field form-control" title="<?php esc_attr_e('Countries', 'essential-real-estate'); ?>" data-selected="<?php echo esc_attr($request_country); ?>" data-default-value="">
```

### ⚫ XSS — `public/templates/property/search-fields/property_country.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_country.php
+++ b/public/templates/property/search-fields/property_country.php
@@ -13 +13 @@
+	    // FIX: esc_html( $request_country )   /* or esc_attr / wp_kses_post depending on context */
 	    <option <?php selected('',$request_country) ?> value=""><?php echo esc_html__('All Countries', 'essential-real-estate') ?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_country.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_country.php
+++ b/public/templates/property/search-fields/property_country.php
@@ -15 +15 @@
+		    // FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 		    <option <?php selected($k,$request_country) ?> value="<?php echo esc_attr($k)?>"><?php echo esc_html($v)?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_garage.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_garage.php
+++ b/public/templates/property/search-fields/property_garage.php
@@ -20 +20 @@
+			    // FIX: esc_html( $request_garage )   /* or esc_attr / wp_kses_post depending on context */
 			    <option <?php selected($request_garage,$n) ?> value="<?php echo esc_attr($n)?>"><?php echo esc_html($n)?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_identity.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_identity.php
+++ b/public/templates/property/search-fields/property_identity.php
@@ -13 +13 @@
+           // FIX: esc_html( $request_property_identity )   /* or esc_attr / wp_kses_post depending on context */
            value="<?php echo esc_attr($request_property_identity); ?>"
```

### ⚫ XSS — `public/templates/property/search-fields/property_land.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_land.php
+++ b/public/templates/property/search-fields/property_land.php
@@ -59 +59 @@
+                // FIX: esc_html( $request_min_land_area )   /* or esc_attr / wp_kses_post depending on context */
                 <option <?php selected($request_min_land_area,$n) ?> value="<?php echo esc_attr($n)?>"><?php echo wp_kses_post(sprintf('%s %s',ere_get_format_number($n), $measurement_units_land_area)) ?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_land.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_land.php
+++ b/public/templates/property/search-fields/property_land.php
@@ -76 +76 @@
+                // FIX: esc_html( $request_max_land_area )   /* or esc_attr / wp_kses_post depending on context */
                 <option <?php selected($request_max_land_area,$n) ?> value="<?php echo esc_attr($n)?>"><?php echo wp_kses_post(sprintf('%s %s',ere_get_format_number($n), $measurement_units_land_area)) ?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_neighborhood.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_neighborhood.php
+++ b/public/templates/property/search-fields/property_neighborhood.php
@@ -11 +11 @@
+    // FIX: esc_html( $request_neighborhood )   /* or esc_attr / wp_kses_post depending on context */
     <select name="neighborhood" class="ere-property-neighborhood-ajax search-field form-control" title="<?php esc_attr_e('Property Neighborhoods', 'essential-real-estate'); ?>" data-selected="<?php echo esc_attr($request_neighborhood); ?>" data-default-value="">
```

### ⚫ XSS — `public/templates/property/search-fields/property_rooms.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_rooms.php
+++ b/public/templates/property/search-fields/property_rooms.php
@@ -20 +20 @@
+			    // FIX: esc_html( $request_rooms )   /* or esc_attr / wp_kses_post depending on context */
 			    <option <?php selected($request_rooms,$n) ?> value="<?php echo esc_attr($n)?>"><?php echo esc_html($n)?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_size.php:57` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_size.php
+++ b/public/templates/property/search-fields/property_size.php
@@ -57 +57 @@
+                    // FIX: esc_html( $request_min_area )   /* or esc_attr / wp_kses_post depending on context */
                     <option <?php selected($request_min_area,$n) ?> value="<?php echo esc_attr($n)?>"><?php echo wp_kses_post(sprintf( '%s %s',ere_get_format_number($n), $measurement_units))?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_size.php:74` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_size.php
+++ b/public/templates/property/search-fields/property_size.php
@@ -74 +74 @@
+                    // FIX: esc_html( $request_max_area )   /* or esc_attr / wp_kses_post depending on context */
                     <option <?php selected($request_max_area,$n) ?> value="<?php echo esc_attr($n)?>"><?php echo wp_kses_post(sprintf( '%s %s',ere_get_format_number($n), $measurement_units))?></option>
```

### ⚫ XSS — `public/templates/property/search-fields/property_state.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_state.php
+++ b/public/templates/property/search-fields/property_state.php
@@ -11 +11 @@
+    // FIX: esc_html( $request_state )   /* or esc_attr / wp_kses_post depending on context */
     <select name="state" class="ere-property-state-ajax search-field form-control" title="<?php esc_attr_e('States', 'essential-real-estate'); ?>" data-selected="<?php echo esc_attr($request_state); ?>" data-default-value="">
```

### ⚫ XSS — `public/templates/property/search-fields/property_status_tabs.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_status_tabs.php
+++ b/public/templates/property/search-fields/property_status_tabs.php
@@ -14 +14 @@
+        // FIX: esc_html( $request_status )   /* or esc_attr / wp_kses_post depending on context */
         <input class="search-field" type='hidden' name="status" value="<?php echo esc_attr( $request_status ); ?>" data-default-value=""/>
```

### ⚫ XSS — `public/templates/property/search-fields/property_title.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/property/search-fields/property_title.php
+++ b/public/templates/property/search-fields/property_title.php
@@ -16 +16 @@
+           // FIX: esc_html( $request_title )   /* or esc_attr / wp_kses_post depending on context */
            value="<?php echo esc_attr($request_title); ?>"
```

### ⚫ XSS — `public/templates/shortcodes/agency/actions/search.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/templates/shortcodes/agency/actions/search.php
+++ b/public/templates/shortcodes/agency/actions/search.php
@@ -11 +11 @@
+            // FIX: esc_html( $keyword )   /* or esc_attr / wp_kses_post depending on context */
             <input type="search" class="form-control" value="<?php echo esc_attr($keyword)?>" name="keyword" placeholder="<?php echo esc_attr__( 'Name or Location', 'essential-real-estate' ); ?>">
```

---

```
======================================
Round Summary

Target:          essential-real-estate
Version:         5.3.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      19  FalsePositives(x-verified): 53
Root Cause:      echo ere_do_shortcode( 'ere_property_gallery', array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
