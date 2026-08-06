# Vulnerability Scan Report — `email-templates` v1.5.14

- Generated: 2026-08-06 05:11:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e926ad78a0e01f0b018bee80ee163269d9761f6287c699baee812f64e473b545`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 8 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/post-smtp-notice/recommend-post-smtp-base.php:363` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/admin/post-smtp-notice/recommend-post-smtp-base.php
+++ b/admin/post-smtp-notice/recommend-post-smtp-base.php
@@ -363 +363 @@
+        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
         error_log( 'POST data: ' . print_r( $_POST, true ) );
```

### 🟠 XSS — `includes/class-mailtpl-woomail-customizer.php:1025` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-mailtpl-woomail-customizer.php
+++ b/includes/class-mailtpl-woomail-customizer.php
@@ -1025 +1025 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🟠 DESERIALIZE — `includes/class-mailtpl-woomail-import-export.php:286` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-mailtpl-woomail-import-export.php
+++ b/includes/class-mailtpl-woomail-import-export.php
@@ -286 +286 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = @unserialize( $raw_data );
```

### 🟡 DESERIALIZE — `includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php:348` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
+++ b/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
@@ -348 +348 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = @unserialize( $raw_data );
```

### 🟢 DESERIALIZE — `includes/class-mailtpl-woomail-import-export.php:192` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-mailtpl-woomail-import-export.php
+++ b/includes/class-mailtpl-woomail-import-export.php
@@ -192 +192 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize( base64_decode( $raw ) );
```

### 🟢 DESERIALIZE — `includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php:237` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
+++ b/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
@@ -237 +237 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data = unserialize( base64_decode( $raw ) );
```

### 🔵 FILE_UPLOAD — `includes/class-mailtpl-woomail-import-export.php:176` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-mailtpl-woomail-import-export.php
+++ b/includes/class-mailtpl-woomail-import-export.php
@@ -176 +176 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$file        = wp_handle_upload( $_FILES['mailtpl-woomail-import-file'], $overrides );
```

### 🔵 LFI — `includes/class-mailtpl-woomail-import-export.php:189` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-mailtpl-woomail-import-export.php
+++ b/includes/class-mailtpl-woomail-import-export.php
@@ -189 +189 @@
+			// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 			$raw  = file_get_contents( $file['file'] );
```

### 🔵 PATH_TRAVERSAL — `includes/class-mailtpl-woomail-import-export.php:197` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-mailtpl-woomail-import-export.php
+++ b/includes/class-mailtpl-woomail-import-export.php
@@ -197 +197 @@
+			// FIX: sanitize_file_name( basename( $file['file'] ) ) + base-dir containment check
 			unlink( $file['file'] );
```

### 🔵 FILE_DELETE — `includes/class-mailtpl-woomail-import-export.php:197` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-mailtpl-woomail-import-export.php
+++ b/includes/class-mailtpl-woomail-import-export.php
@@ -197 +197 @@
+			// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 			unlink( $file['file'] );
```

### 🔵 FILE_UPLOAD — `includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php:219` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
+++ b/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
@@ -219 +219 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$file = wp_handle_upload( $_FILES['mailtpl-woomail-import-file'], $overrides );
```

### 🔵 LFI — `includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php:233` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
+++ b/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
@@ -233 +233 @@
+			// FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
 			$raw = file_get_contents( $file['file'] );
```

### 🔵 PATH_TRAVERSAL — `includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php:243` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
+++ b/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
@@ -243 +243 @@
+			// FIX: sanitize_file_name( basename( $file['file'] ) ) + base-dir containment check
 			unlink( $file['file'] );
```

### 🔵 FILE_DELETE — `includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php:243` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
+++ b/includes/woocommerce-customizer/class-mailtpl-woomail-import-export.php
@@ -243 +243 @@
+			// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 			unlink( $file['file'] );
```

### 🔶 FILE_UPLOAD — `includes/class-mailtpl-woomail-import-export.php:155` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `TEST_TYPE=false`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: TEST_TYPE=false in import_woomail (reach=?) - core mime check disabled

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `includes/class-mailtpl-woomail-import-export.php:155` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in import_woomail (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `admin/post-smtp-notice/recommend-post-smtp-base.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/post-smtp-notice/recommend-post-smtp-base.php
+++ b/admin/post-smtp-notice/recommend-post-smtp-base.php
@@ -396 +396 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( "https://connect.postmansmtp.com/wp-json/update/v1/update?site_url={$site_url}&status={$status}&plugin_slug={$plugin_slug}", array(
```

### ⚫ SSRF — `admin/post-smtp-notice/recommend-post-smtp-admin-notice.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/post-smtp-notice/recommend-post-smtp-admin-notice.php
+++ b/admin/post-smtp-notice/recommend-post-smtp-admin-notice.php
@@ -179 +179 @@
+        // FIX: wp_http_validate_url( $response ) + host allowlist before the request
         $response = wp_remote_post( "https://connect.postmansmtp.com/wp-json/update/v1/update?site_url={$site_url}&status={$status}&plugin_slug={$plugin_slug}", array(
```

---

```
======================================
Round Summary

Target:          email-templates
Version:         1.5.14
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 2
Root Cause:      error_log( 'POST data: ' . print_r( $_POST, true ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
