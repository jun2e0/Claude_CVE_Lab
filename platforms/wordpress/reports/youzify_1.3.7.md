# Vulnerability Scan Report — `youzify` v1.3.7

- Generated: 2026-07-20 15:29:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `428c0538fad24a8e59b4be44b53a61b54d822ed778898805b259a8a502eb9ff8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/admin/class-youzify-admin.php:1031` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-youzify-admin.php
+++ b/includes/admin/class-youzify-admin.php
@@ -1031 +1031 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 include $file;
```

### 🟡 SSRF — `includes/public/core/membership/class-youzify-register.php:90` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/public/core/membership/class-youzify-register.php
+++ b/includes/public/core/membership/class-youzify-register.php
@@ -90 +90 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 XSS — `includes/public/core/membership/general/youzify-membership-general-functions.php:289` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/public/core/membership/general/youzify-membership-general-functions.php
+++ b/includes/public/core/membership/general/youzify-membership-general-functions.php
@@ -289 +289 @@
+// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'bp_members_signup_error_message', "<div class=\"error\">" . $error_message . "</div>" );
```

### 🟢 FILE_UPLOAD — `includes/public/core/class-youzify-attachments.php:655` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/public/core/class-youzify-attachments.php
+++ b/includes/public/core/class-youzify-attachments.php
@@ -655 +655 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $movefile = wp_handle_upload( $upload_args, array( 'test_form' => false ) );
```

### 🟢 FILE_UPLOAD — `includes/public/core/class-youzify-attachments.php:663` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/public/core/class-youzify-attachments.php
+++ b/includes/public/core/class-youzify-attachments.php
@@ -663 +663 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $movefile = wp_handle_upload( $upload_args, array( 'test_form' => false ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/public/core/class-youzify-ajax.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:youzify_unlink_provider_account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax unlink_instagram_provider_account() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/public/core/class-youzify-attachments.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:youzify_upload_wall_attachments`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax upload_attachments() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/public/core/class-youzify-attachments.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upload_files`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax upload_profile_files() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `includes/admin/class-youzify-admin.php:1380` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-youzify-admin.php
+++ b/includes/admin/class-youzify-admin.php
@@ -1380 +1380 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( YOUZIFY_STORE_URL, $args );
```

### ⚫ LFI — `includes/public/core/hybridauth/Thirdparty/OAuth/OAuthRequest.php:70` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('thirdparty'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/public/core/hybridauth/Thirdparty/OAuth/OAuthRequest.php
+++ b/includes/public/core/hybridauth/Thirdparty/OAuth/OAuthRequest.php
@@ -70 +70 @@
+                // FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
                 $post_data  = OAuthUtil::parse_parameters(file_get_contents(self::$POST_INPUT));
```

### ⚫ XSS — `includes/public/core/membership/class-youzify-form.php:817` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/core/membership/class-youzify-form.php
+++ b/includes/public/core/membership/class-youzify-form.php
@@ -817 +817 @@
+					// FIX: esc_html( $_GET['redirect_to'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="hidden" name="redirect_to" value="<?php echo esc_url( $_GET['redirect_to'] ); ?>">
```

### ⚫ XSS — `includes/public/core/wall/class-youzify-functions.php:347` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/core/wall/class-youzify-functions.php
+++ b/includes/public/core/wall/class-youzify-functions.php
@@ -347 +347 @@
+		// FIX: esc_html( $linkPreview )   /* or esc_attr / wp_kses_post depending on context */
 		echo $linkPreview->crawl( strip_tags( sanitize_text_field( $_POST['text'] ) ), -1, '' );
```

### ⚫ XSS — `includes/public/templates/activity/post-form.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/public/templates/activity/post-form.php
+++ b/includes/public/templates/activity/post-form.php
@@ -27 +27 @@
+			// FIX: esc_html( $_GET['r'] )   /* or esc_attr / wp_kses_post depending on context */
 			><?php if ( isset( $_GET['r'] ) ) : ?>@<?php echo esc_textarea( $_GET['r'] ); ?> <?php endif; ?></textarea>
```

---

```
======================================
Round Summary

Target:          youzify
Version:         1.3.7
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 5
Root Cause:      include $file;
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
