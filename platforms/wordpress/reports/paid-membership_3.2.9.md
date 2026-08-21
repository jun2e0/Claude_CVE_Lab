# Vulnerability Scan Report — `paid-membership` v3.2.9

- Generated: 2026-08-21 05:43:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e00cc4d458cfb91cc359268cb211fa0e6e8921eb7b1183db0cce8f34349ad91`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 2 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 4 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `inc/options.php:3233` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/options.php
+++ b/inc/options.php
@@ -3233 +3233 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🟡 SQLI — `inc/shortcodes.php:6853` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -6853 +6853 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results( $sql, 'ARRAY_A' );
```

### 🟢 FILE_UPLOAD — `inc/shortcodes.php:3598` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -3598 +3598 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $movefile = wp_handle_upload( $file, array( 'test_form' => false ) );
```

### 🟢 FILE_DELETE — `paid-membership.php:87` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file)]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/paid-membership.php
+++ b/paid-membership.php
@@ -87 +87 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 return wp_delete_file( $file );
```

### 🟢 PATH_TRAVERSAL — `paid-membership.php:1260` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $collections/$path)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/paid-membership.php
+++ b/paid-membership.php
@@ -1260 +1260 @@
+// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 if ( ! copy( $path, $newPath ) ) {
```

### 🟢 PATH_TRAVERSAL — `paid-membership.php:1272` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $collections/$path)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/paid-membership.php
+++ b/paid-membership.php
@@ -1272 +1272 @@
+// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 if ( ! copy( $path, $newPath ) ) {
```

### 🔵 LFI — `inc/shortcodes.php:4468` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -4468 +4468 @@
+					// FIX: use an allowlist; validate_file($content_seller_data['include']) and restrict to a known base dir
 					if ( isset( $content_seller_data['include'] ) && is_array( $content_seller_data['include'] ) ) {
```

### 🔵 LFI — `inc/shortcodes.php:4469` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches include/require, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -4469 +4469 @@
+						// FIX: use an allowlist; validate_file($content_seller_data['include']) and restrict to a known base dir
 						foreach ( $content_seller_data['include'] as $includeP ) {
```

### 🔵 FILE_UPLOAD — `inc/shortcodes.php:4912` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -4912 +4912 @@
+	    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	    $errorUp = self::handle_upload( $guest_file, $newpath ); // handle trough wp_handle_upload()
```

### 🔵 LFI — `inc/shortcodes.php:6088` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -6088 +6088 @@
+			// FIX: use an allowlist; validate_file($in) and restrict to a known base dir
 			if ( ! $in = @fopen( $plupload_file['tmp_name'], 'rb' ) ) {
```

### 🔶 XSS — `inc/shortcodes.php:1759` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=AJAX-NOPRIV, key=download-views)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `inc/shortcodes.php:5964` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in vwpm_plupload (reach=AJAX-NOPRIV) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SSRF — `inc/shortcodes.php:4856` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -4856 +4856 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response   = wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify' . '?secret=' . $options['recaptchaSecret'] . '&response=' . $recaptcha_response );
```

### ⚫ FILE_UPLOAD — `inc/shortcodes.php:3694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -3694 +3694 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$errorUp = self::handle_upload( $featured_image, $destination ); // handle trough wp_handle_upload()
```

### ⚫ LFI — `inc/shortcodes.php:6092` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches fopen, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -6092 +6092 @@
+			// FIX: use an allowlist; validate_file($in) and restrict to a known base dir
 			if ( ! $in = @fopen( 'php://input', 'rb' ) ) {
```

### ⚫ LFI — `paid-membership.php:1124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/paid-membership.php
+++ b/paid-membership.php
@@ -1124 +1124 @@
+					// FIX: use an allowlist; validate_file($rawdata) and restrict to a known base dir
 					$rawdata = file_get_contents( 'php://input' );
```

### ⚫ XSS — `inc/shortcodes.php:5136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -5136 +5136 @@
+            // FIX: esc_html( $categories )   /* or esc_attr / wp_kses_post depending on context */
             $categories = '<div class="field><label for="category">' . esc_html__( 'Category', 'paid-membership' ) . ' </label> ' . wp_dropdown_categories( 'show_count=0&echo=0&name=category&hide_empty=0&class=ui+dropdown+fluid&selected=' . ( isset( $guest_upload_data['category'] ) ? absint( $guest_upload_data['category'] ) : 0 ) ) . '</div>';
```

---

```
======================================
Round Summary

Target:          paid-membership
Version:         3.2.9
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      12  FalsePositives(x-verified): 5
Root Cause:      $result = $wpdb->get_results( $sql, 'ARRAY_A' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
