# Vulnerability Scan Report — `schema-and-structured-data-for-wp` v1.66

- Generated: 2026-09-13 23:38:21Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fad95af3c1c670df02222746309e16b1644c31352484541a6dab46a5e640056a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔶 axis_review | 15 |
| 🟣 authz_review | 2 |
| 🧭 sweep_review | 2 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 4 |

> Knowledge base has 28 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `modules/reviews/class-saswp-reviews-collection.php:831` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-collection.php
+++ b/modules/reviews/class-saswp-reviews-collection.php
@@ -831 +831 @@
+// FIX: json_decode($reviews_list) OR unserialize($reviews_list, ['allowed_classes' => false])
 $reviews_list = unserialize($post_meta['saswp_total_reviews'][0]);
```

### 🟡 DESERIALIZE — `modules/reviews/class-saswp-reviews-collection.php:1057` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-collection.php
+++ b/modules/reviews/class-saswp-reviews-collection.php
@@ -1057 +1057 @@
+// FIX: json_decode($selected_val) OR unserialize($selected_val, ['allowed_classes' => false])
 $selected_val = unserialize($post_meta['saswp_collection_where'][0]);
```

### 🟡 DESERIALIZE — `modules/reviews/class-saswp-reviews-collection.php:1092` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-collection.php
+++ b/modules/reviews/class-saswp-reviews-collection.php
@@ -1092 +1092 @@
+// FIX: json_decode($where_data) OR unserialize($where_data, ['allowed_classes' => false])
 $where_data = unserialize($post_meta['saswp_collection_where_data'][0]);
```

### 🟢 SSRF — `admin_section/common-function.php:68` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin_section/common-function.php
+++ b/admin_section/common-function.php
@@ -68 +68 @@
+// FIX: wp_http_validate_url( $resultset ) + host allowlist before the request
 $resultset       = wp_remote_get($url);
```

### 🟢 FILE_DELETE — `admin_section/common-function.php:5502` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $url)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/admin_section/common-function.php
+++ b/admin_section/common-function.php
@@ -5502 +5502 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $file );
```

### 🟢 OPTIONS_WRITE — `admin_section/settings.php:725` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin_section/settings.php
+++ b/admin_section/settings.php
@@ -725 +725 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('saswp-file-upload_url',sanitize_url($url));
```

### 🟢 OPTIONS_WRITE — `admin_section/settings.php:746` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin_section/settings.php
+++ b/admin_section/settings.php
@@ -746 +746 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('saswp_rv_csv_upload_url',sanitize_url($url));
```

### 🟢 LFI — `modules/reviews/class-saswp-reviews-service.php:350` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-service.php
+++ b/modules/reviews/class-saswp-reviews-service.php
@@ -350 +350 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen($url, "r");
```

### 🟢 RCE — `output/markup.php:3266` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/output/markup.php
+++ b/output/markup.php
@@ -3266 +3266 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $markup ) + allowlist
 $markup = call_user_func($type_func, $schema_id, $schema_post_id, $all_post_meta);
```

### 🟢 RCE — `output/markup.php:3396` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/output/markup.php
+++ b/output/markup.php
@@ -3396 +3396 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $markup ) + allowlist
 $markup = call_user_func($type_func, $schema_id, $schema_post_id, $all_post_meta);
```

### 🟢 XSS — `view/class-saswp-post-specific.php:213` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/view/class-saswp-post-specific.php
+++ b/view/class-saswp-post-specific.php
@@ -213 +213 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟢 XSS — `view/help.php:46` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/view/help.php
+++ b/view/help.php
@@ -46 +46 @@
+// FIX: esc_html( $location )   /* or esc_attr / wp_kses_post depending on context */
 <div class="saswp-front-location-inst <?php echo (  $location == 1  ? '' : 'saswp_hide' ); ?>">
```

### 🔵 FILE_UPLOAD — `admin_section/settings.php:723` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin_section/settings.php
+++ b/admin_section/settings.php
@@ -723 +723 @@
-              $urls = wp_handle_upload($_FILES["saswp_import_backup"], array('test_form' => FALSE));    
+              // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
+              $urls = wp_handle_upload($_FILES["saswp_import_backup"], array('test_form' => FALSE));
```

### 🔵 FILE_UPLOAD — `admin_section/settings.php:744` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin_section/settings.php
+++ b/admin_section/settings.php
@@ -744 +744 @@
-               $urls = wp_handle_upload($_FILES["saswp_upload_rv_csv"], array('test_form' => FALSE));    
+               // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
+               $urls = wp_handle_upload($_FILES["saswp_upload_rv_csv"], array('test_form' => FALSE));
```

### 🔵 FILE_UPLOAD — `modules/reviews/class-saswp-review-feature-frontend.php:741` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-review-feature-frontend.php
+++ b/modules/reviews/class-saswp-review-feature-frontend.php
@@ -741 +741 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded         = wp_handle_upload($file, $upload_overrides);
```

### 🔵 FILE_UPLOAD — `modules/reviews/class-saswp-review-feature-frontend.php:922` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-review-feature-frontend.php
+++ b/modules/reviews/class-saswp-review-feature-frontend.php
@@ -922 +922 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded         = wp_handle_upload($file, $upload_overrides);
```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/reviews/class-saswp-reviews-form.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:saswp_review_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler saswp_save_review_form_data() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `modules/reviews/class-saswp-reviews-form.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-admin-post:saswp_review_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-admin-post handler saswp_save_review_form_data() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/help.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=saswp_loc_display_on_front)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/paywall.php:41` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=schema_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/paywall.php:44` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=schema_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/paywall.php:53` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=schema_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:926` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=schema_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:942` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=saswp_enable_itemlist_schema)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:944` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=saswp_enable_itemlist_schema)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:987` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=saswp_enable_speakable_schema)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:996` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=saswp_enable_videoobject)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:1005` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=saswp_enable_faq_schema)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:1015` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=saswp_enable_append_reviews)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:1176` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=schema_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:1189` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=schema_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:1235` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=schema_options)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `view/schema-type.php:1456` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=schema_options)

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `admin_post_nopriv_saswp_review_form -> saswp_save_review_form_data`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point admin_post_nopriv_saswp_review_form reaches saswp_save_review_form_data() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_saswp_review_form -> saswp_save_review_form_data`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_saswp_review_form reaches saswp_save_review_form_data() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin_section/class-saswp-newsletter-popup.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin_section/class-saswp-newsletter-popup.php
+++ b/admin_section/class-saswp-newsletter-popup.php
@@ -49 +49 @@
+// FIX: wp_http_validate_url( $api_url ) + host allowlist before the request
 wp_remote_post( $api_url, array( 'timeout' => 15, 'sslverify' => false, 'body' => $api_params ) );
```

### ⚫ XSS — `modules/reviews/class-saswp-reviews-collection.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-collection.php
+++ b/modules/reviews/class-saswp-reviews-collection.php
@@ -386 +386 @@
+// FIX: esc_html( $reviews_list )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(array('status' => true, 'message'=> $reviews_list));
```

### ⚫ SSRF — `modules/reviews/class-saswp-reviews-form.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/class-saswp-reviews-form.php
+++ b/modules/reviews/class-saswp-reviews-form.php
@@ -143 +143 @@
+// FIX: wp_http_validate_url( $resultset ) + host allowlist before the request
 $resultset       = wp_remote_get($url);
```

### ⚫ SSRF — `modules/reviews/class-saswp-reviews-form.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: STORED(2nd-order) reaches an unvalidated wp_remote_* (no validation) from STORED(2nd-order) in saswp_save_review_form_data, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          schema-and-structured-data-for-wp
Version:         1.66
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      35  FalsePositives(x-verified): 4
Root Cause:      $reviews_list = unserialize($post_meta['saswp_total_reviews'][0]);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
