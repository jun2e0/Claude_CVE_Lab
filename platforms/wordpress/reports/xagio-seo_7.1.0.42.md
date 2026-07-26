# Vulnerability Scan Report — `xagio-seo` v7.1.0.42

- Generated: 2026-07-26 04:14:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3284bb6e273d3ded240ac7af05d921356acc252d5abb43ac3334bcce1217abbb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 14 |

## Findings (candidates / confirmed)

### 🟡 LFI — `helpers.php:590` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/helpers.php
+++ b/helpers.php
@@ -590 +590 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 require_once($path);
```

### 🟡 SSRF — `inc/xagio_ringrobin.php:338` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/xagio_ringrobin.php
+++ b/inc/xagio_ringrobin.php
@@ -338 +338 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟡 DESERIALIZE — `modules/nichehunter/models/xagio_nichehunter.php:221` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/nichehunter/models/xagio_nichehunter.php
+++ b/modules/nichehunter/models/xagio_nichehunter.php
@@ -221 +221 @@
+// FIX: json_decode($xagio_output[$xagio_i]) OR unserialize($xagio_output[$xagio_i], ['allowed_classes' => false])
 $xagio_output[$xagio_i]['history'] = maybe_unserialize($xagio_output[$xagio_i]['history']);
```

### 🟡 DESERIALIZE — `modules/seo/models/xagio_schema.php:79` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/seo/models/xagio_schema.php
+++ b/modules/seo/models/xagio_schema.php
@@ -79 +79 @@
+// FIX: json_decode($xagio_schemas) OR unserialize($xagio_schemas, ['allowed_classes' => false])
 $xagio_schemas = maybe_unserialize($xagio_schemas);
```

### 🟢 FILE_UPLOAD — `modules/rescuecenter/models/xagio_rescue.php:572` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $xagio_file)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/modules/rescuecenter/models/xagio_rescue.php
+++ b/modules/rescuecenter/models/xagio_rescue.php
@@ -572 +572 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $uploaded_file = wp_handle_upload($xagio_file, $upload_overrides);
```

### 🔵 FILE_UPLOAD — `modules/linkmanagement/models/xagio_shortcodes.php:234` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/linkmanagement/models/xagio_shortcodes.php
+++ b/modules/linkmanagement/models/xagio_shortcodes.php
@@ -234 +234 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $uploaded_file = wp_handle_upload($_FILES['file-import'], $upload_overrides);
```

### 🔵 LFI — `modules/ocw/models/xagio_ocw.php:1380` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/ocw/models/xagio_ocw.php
+++ b/modules/ocw/models/xagio_ocw.php
@@ -1380 +1380 @@
+                // FIX: use an allowlist; validate_file($manifest) and restrict to a known base dir
                 $manifest = json_decode(file_get_contents($tmp_path), true);
```

### 🔵 FILE_UPLOAD — `modules/projectplanner/models/xagio_groups.php:338` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/projectplanner/models/xagio_groups.php
+++ b/modules/projectplanner/models/xagio_groups.php
@@ -338 +338 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $uploaded_file = wp_handle_upload($_FILES['file-import'], $upload_overrides);
```

### 🔵 FILE_UPLOAD — `modules/projectplanner/models/xagio_projects.php:2182` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/projectplanner/models/xagio_projects.php
+++ b/modules/projectplanner/models/xagio_projects.php
@@ -2182 +2182 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $uploaded_file = wp_handle_upload($_FILES['file-import'], $upload_overrides);
```

### ⚪ SQLI — `modules/ai/models/xagio_ai.php:734` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/ai/models/xagio_ai.php
+++ b/modules/ai/models/xagio_ai.php
@@ -734 +734 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $keywords )   /* never interpolate raw */
             $keywords     = $wpdb->get_results(
```

### ⚪ SQLI — `modules/ai/models/xagio_ai.php:3647` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/modules/ai/models/xagio_ai.php
+++ b/modules/ai/models/xagio_ai.php
@@ -3647 +3647 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $keywords )   /* never interpolate raw */
             $keywords = $wpdb->get_results(
```

## Cross-verified false positives

### ⚫ SSRF — `modules/clone/models/xagio_clone.php:433` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/clone/models/xagio_clone.php
+++ b/modules/clone/models/xagio_clone.php
@@ -433 +433 @@
+// FIX: wp_http_validate_url( $xagio_response ) + host allowlist before the request
 $xagio_response = wp_remote_get($BACKUP, [
```

### ⚫ SSRF — `modules/seo/models/xagio_schema.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/seo/models/xagio_schema.php
+++ b/modules/seo/models/xagio_schema.php
@@ -171 +171 @@
+// FIX: wp_http_validate_url( $xagio_response ) + host allowlist before the request
 $xagio_response = wp_remote_post($structuredData_URL, $xagio_args);
```

### ⚫ SSRF — `modules/seo/models/xagio_schema.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/seo/models/xagio_schema.php
+++ b/modules/seo/models/xagio_schema.php
@@ -328 +328 @@
+// FIX: wp_http_validate_url( $xagio_response ) + host allowlist before the request
 $xagio_response = wp_remote_get(XAGIO_PANEL_URL . "/api/schema?$http_query", [
```

### ⚫ DESERIALIZE — `modules/seo/models/xagio_seo.php:317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/seo/models/xagio_seo.php
+++ b/modules/seo/models/xagio_seo.php
@@ -317 +317 @@
+// FIX: json_decode($meta_value) OR unserialize($meta_value, ['allowed_classes' => false])
 $meta_value = maybe_unserialize( $meta_value );
```

### ⚫ SSRF — `modules/settings/models/xagio_settings.php:431` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/settings/models/xagio_settings.php
+++ b/modules/settings/models/xagio_settings.php
@@ -431 +431 @@
+// FIX: wp_http_validate_url( $xagio_response ) + host allowlist before the request
 $xagio_response     = wp_remote_post('https://www.google.com/recaptcha/api/siteverify', [
```

### ⚫ SSRF — `modules/settings/models/xagio_settings.php:478` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/modules/settings/models/xagio_settings.php
+++ b/modules/settings/models/xagio_settings.php
@@ -478 +478 @@
+// FIX: wp_http_validate_url( $xagio_response ) + host allowlist before the request
 $xagio_response           = wp_remote_post('https://www.google.com/recaptcha/api/siteverify', [
```

### ⚫ SSRF — `inc/xagio_ringrobin.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $body/$path)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/inc/xagio_ringrobin.php
+++ b/inc/xagio_ringrobin.php
@@ -250 +250 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_request($url, $args);
```

### ⚫ FILE_UPLOAD — `modules/backups/models/xagio_backups.php:1579` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/backups/models/xagio_backups.php
+++ b/modules/backups/models/xagio_backups.php
@@ -1579 +1579 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $uploaded_file = wp_handle_upload($_FILES['file'], $upload_overrides);
```

### ⚫ FILE_UPLOAD — `modules/backups/models/xagio_backups.php:1669` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/backups/models/xagio_backups.php
+++ b/modules/backups/models/xagio_backups.php
@@ -1669 +1669 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $uploaded_file = wp_handle_upload($_FILES['file'], $upload_overrides);
```

### ⚫ FILE_UPLOAD — `modules/backups/models/xagio_backups.php:1745` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/backups/models/xagio_backups.php
+++ b/modules/backups/models/xagio_backups.php
@@ -1745 +1745 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $uploaded_file = wp_handle_upload($_FILES['file'], $upload_overrides);
```

### ⚫ XSS — `modules/ocw/page.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/ocw/page.php
+++ b/modules/ocw/page.php
@@ -128 +128 @@
+                            // FIX: esc_html( $_GET['project_name'] )   /* or esc_attr / wp_kses_post depending on context */
                             <b>Project</b>: <?php echo wp_kses_post(sanitize_text_field(wp_unslash($_GET['project_name']))); ?>
```

### ⚫ XSS — `modules/ocw/page.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/ocw/page.php
+++ b/modules/ocw/page.php
@@ -131 +131 @@
+                               // FIX: esc_html( $_GET['project_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                value="<?php echo wp_kses_post(absint(wp_unslash($_GET['project_id']))); ?>"/>
```

### ⚫ SQLI — `modules/reviews/models/xagio_reviews.php:768` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/reviews/models/xagio_reviews.php
+++ b/modules/reviews/models/xagio_reviews.php
@@ -768 +768 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
                 $data           = $wpdb->get_row($wpdb->prepare('SELECT * FROM xag_reviews WHERE id = %d', intval($_POST['id'])), ARRAY_A);
```

### ⚫ XSS — `modules/silobuilder/page.php:678` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/silobuilder/page.php
+++ b/modules/silobuilder/page.php
@@ -678 +678 @@
+                        // FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
                         <a href="<?php echo 'https://' . esc_attr(sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST']))) . '/'; ?>"><?php echo 'https://' . esc_attr(sanitize_text_field(wp_unslash($_SERVER['HTTP_HOST']))) . '/'; ?> </a><input type="text" class="xagio-input-text-mini post-page-url" placeholder="">
```

---

```
======================================
Round Summary

Target:          xagio-seo
Version:         7.1.0.42
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 14
Root Cause:      require_once($path);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
