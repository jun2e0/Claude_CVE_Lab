# Vulnerability Scan Report — `mxchat-basic` v3.2.14

- Generated: 2026-07-25 05:18:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ca016854d89b909f7da6bb993167f434270d910065382bfbdadaf76cc427c4e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 15 |
| ⚫ likely_false_positive | 15 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/class-mxchat-integrator.php:4184` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [second-order stored->read]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-integrator.php
+++ b/includes/class-mxchat-integrator.php
@@ -4184 +4184 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     if (!move_uploaded_file($file['tmp_name'], $pdf_path)) {
```

### 🟡 SSRF — `admin/class-ajax-handler.php:1236` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-ajax-handler.php
+++ b/admin/class-ajax-handler.php
@@ -1236 +1236 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get(
```

### 🟢 SSRF — `admin/class-ajax-handler.php:201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/class-ajax-handler.php
+++ b/admin/class-ajax-handler.php
@@ -201 +201 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, array(
```

### 🟢 XSS — `includes/admin-settings-page.php:1671` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings-page.php
+++ b/includes/admin-settings-page.php
@@ -1671 +1671 @@
+// FIX: esc_html( $global_select_value )   /* or esc_attr / wp_kses_post depending on context */
 <div class="mxch-field mxch-rate-limit-custom-field" data-mxch-custom-for="rate_limits_global_limit_custom" <?php echo $global_select_value === '__custom__' ? '' : 'hidden'; ?>>
```

### 🟢 XSS — `includes/admin-settings-page.php:1723` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings-page.php
+++ b/includes/admin-settings-page.php
@@ -1723 +1723 @@
+// FIX: esc_html( $global_is_unlimited )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $global_is_unlimited ? 'hidden' : ''; ?>>
```

### 🟢 XSS — `includes/admin-settings-page.php:1747` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin-settings-page.php
+++ b/includes/admin-settings-page.php
@@ -1747 +1747 @@
+// FIX: esc_html( $global_is_unlimited )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $global_is_unlimited ? '' : 'hidden'; ?>>
```

### 🟢 XSS — `includes/class-mxchat-admin.php:8070` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-admin.php
+++ b/includes/class-mxchat-admin.php
@@ -8070 +8070 @@
+// FIX: esc_html( $visibility_mode )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="radio" name="post_type_visibility_mode" value="all" ' . checked($visibility_mode, 'all', false) . ' />';
```

### 🟢 XSS — `includes/class-mxchat-admin.php:8075` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-admin.php
+++ b/includes/class-mxchat-admin.php
@@ -8075 +8075 @@
+// FIX: esc_html( $visibility_mode )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="radio" name="post_type_visibility_mode" value="include" ' . checked($visibility_mode, 'include', false) . ' />';
```

### 🟢 LFI — `includes/class-mxchat-admin.php:8075` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-admin.php
+++ b/includes/class-mxchat-admin.php
@@ -8075 +8075 @@
+// FIX: use an allowlist; validate_file($visibility_mode) and restrict to a known base dir
 echo '<input type="radio" name="post_type_visibility_mode" value="include" ' . checked($visibility_mode, 'include', false) . ' />';
```

### 🟢 XSS — `includes/class-mxchat-admin.php:8080` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-admin.php
+++ b/includes/class-mxchat-admin.php
@@ -8080 +8080 @@
+// FIX: esc_html( $visibility_mode )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="radio" name="post_type_visibility_mode" value="exclude" ' . checked($visibility_mode, 'exclude', false) . ' />';
```

### 🟢 SSRF — `includes/class-mxchat-editor-assistant-rest.php:518` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $opts/$user_content)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-editor-assistant-rest.php
+++ b/includes/class-mxchat-editor-assistant-rest.php
@@ -518 +518 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($cfg['chat_url'], array(
```

### 🟢 SSRF — `includes/class-mxchat-integrator.php:11409` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `curl_exec`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches curl_exec

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-integrator.php
+++ b/includes/class-mxchat-integrator.php
@@ -11409 +11409 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = curl_exec($ch);
```

### 🔵 XSS — `includes/admin-knowledge-page.php:710` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin-knowledge-page.php
+++ b/includes/admin-knowledge-page.php
@@ -710 +710 @@
+                        // FIX: esc_html( $yt_prefill )   /* or esc_attr / wp_kses_post depending on context */
                         <div class="mxch-field" id="mxchat-youtube-description-field" style="<?php echo $yt_prefill ? '' : 'display: none;'; ?>">
```

### 🔵 FILE_UPLOAD — `includes/class-mxchat-word-handler.php:68` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches move_uploaded_file, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-word-handler.php
+++ b/includes/class-mxchat-word-handler.php
@@ -68 +68 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (!move_uploaded_file($file['tmp_name'], $word_path)) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `mxchat-basic.php:1756` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mxchat_save_rating`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler mxchat_save_session_rating() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `mxchat-basic.php:1755` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mxchat_save_rating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax mxchat_save_session_rating() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-ajax-handler.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mxchat_deactivate_license`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax mxchat_deactivate_license() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-admin.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_live_agent_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_live_agent_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-admin.php:77` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_theme_migration_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_theme_migration_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-content-generator.php:40` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mxchat_generate_content_background`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler handle_generate_content_background() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-content-generator.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mxchat_generate_content_background`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax handle_generate_content_background() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-integrator.php:286` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mxchat_fetch_conversation_history`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler mxchat_fetch_conversation_history() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-integrator.php:300` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mxchat_upload_pdf`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler handle_pdf_upload() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-integrator.php:313` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mxchat_handle_save_email_and_response`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler mxchat_handle_save_email_and_response() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-integrator.php:328` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:mxchat_track_url_click`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. unauth-ajax handler mxchat_track_url_click() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-integrator.php:285` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mxchat_fetch_conversation_history`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax mxchat_fetch_conversation_history() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-integrator.php:299` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mxchat_upload_pdf`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax handle_pdf_upload() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-integrator.php:314` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mxchat_handle_save_email_and_response`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax mxchat_handle_save_email_and_response() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-mxchat-integrator.php:327` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:mxchat_track_url_click`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax mxchat_track_url_click() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/class-ajax-handler.php:307` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom-df, semgrep) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/class-ajax-handler.php
+++ b/admin/class-ajax-handler.php
@@ -307 +307 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get($url, array(
```

### ⚫ SSRF — `admin/class-knowledge-manager.php:6584` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-knowledge-manager.php
+++ b/admin/class-knowledge-manager.php
@@ -6584 +6584 @@
+// FIX: wp_http_validate_url( $list_response ) + host allowlist before the request
 $list_response = wp_remote_get($list_url, array(
```

### ⚫ SSRF — `admin/class-knowledge-manager.php:6623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-knowledge-manager.php
+++ b/admin/class-knowledge-manager.php
@@ -6623 +6623 @@
+// FIX: wp_http_validate_url( $delete_response ) + host allowlist before the request
 $delete_response = wp_remote_post($delete_url, array(
```

### ⚫ SSRF — `admin/class-knowledge-manager.php:6805` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-knowledge-manager.php
+++ b/admin/class-knowledge-manager.php
@@ -6805 +6805 @@
+// FIX: wp_http_validate_url( $list_response ) + host allowlist before the request
 $list_response = wp_remote_get($list_url, array(
```

### ⚫ SSRF — `admin/class-knowledge-manager.php:6841` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-knowledge-manager.php
+++ b/admin/class-knowledge-manager.php
@@ -6841 +6841 @@
+// FIX: wp_http_validate_url( $delete_response ) + host allowlist before the request
 $delete_response = wp_remote_post("https://{$host}/vectors/delete", array(
```

### ⚫ SSRF — `includes/class-mxchat-admin.php:7807` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-admin.php
+++ b/includes/class-mxchat-admin.php
@@ -7807 +7807 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get('https://openrouter.ai/api/v1/models', array(
```

### ⚫ DESERIALIZE — `admin/class-ajax-handler.php:1035` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/admin/class-ajax-handler.php
+++ b/admin/class-ajax-handler.php
@@ -1035 +1035 @@
+// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 $options = $current_options_raw !== null ? maybe_unserialize($current_options_raw) : array();
```

### ⚫ SSRF — `admin/class-knowledge-manager.php:4772` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/admin/class-knowledge-manager.php
+++ b/admin/class-knowledge-manager.php
@@ -4772 +4772 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($endpoint, array(
```

### ⚫ SSRF — `includes/class-mxchat-admin.php:10622` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-admin.php
+++ b/includes/class-mxchat-admin.php
@@ -10622 +10622 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($endpoint, array(
```

### ⚫ SSRF — `includes/class-mxchat-content-generator.php:2484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $model/$opts/$user_content)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-content-generator.php
+++ b/includes/class-mxchat-content-generator.php
@@ -2484 +2484 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, array(
```

### ⚫ SSRF — `includes/class-mxchat-integrator.php:5546` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-integrator.php
+++ b/includes/class-mxchat-integrator.php
@@ -5546 +5546 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($endpoint, $args);
```

### ⚫ SSRF — `includes/class-mxchat-utils.php:594` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $api_key); second-order stored->read]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-mxchat-utils.php
+++ b/includes/class-mxchat-utils.php
@@ -594 +594 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($endpoint, $args);
```

### ⚫ FILE_UPLOAD — `admin/class-knowledge-manager.php:582` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-knowledge-manager.php
+++ b/admin/class-knowledge-manager.php
@@ -582 +582 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     if (!move_uploaded_file($file['tmp_name'], $pdf_path)) {
```

### ⚫ SQLI — `admin/class-knowledge-manager.php:2350` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-knowledge-manager.php
+++ b/admin/class-knowledge-manager.php
@@ -2350 +2350 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $entries )   /* never interpolate raw */
     $entries = $wpdb->get_results($wpdb->prepare($query, $where_values));
```

### ⚫ XSS — `includes/admin-knowledge-page.php:683` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin-knowledge-page.php
+++ b/includes/admin-knowledge-page.php
@@ -683 +683 @@
+                    // FIX: esc_html( $yt_prefill )   /* or esc_attr / wp_kses_post depending on context */
                     <form id="mxchat-youtube-form" method="post" action="<?php echo esc_url(admin_url('admin-post.php?action=mxchat_submit_youtube')); ?>"<?php echo $yt_prefill ? ' data-yt-prefill="1"' : ''; ?>>
```

---

```
======================================
Round Summary

Target:          mxchat-basic
Version:         3.2.14
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 15
Root Cause:      if (!move_uploaded_file($file['tmp_name'], $pdf_path)) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
