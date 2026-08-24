# Vulnerability Scan Report — `picture-gallery` v1.6.6

- Generated: 2026-08-24 12:20:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2e2e2b629149104850861f50e482374e094e47f0ff807c2b12729e83d4d42561`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `inc/shortcodes.php:1464` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -1464 +1464 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $movefile = wp_handle_upload( $file, array( 'test_form' => false ) );
```

### 🟢 FILE_UPLOAD — `picture-gallery.php:667` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/picture-gallery.php
+++ b/picture-gallery.php
@@ -667 +667 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $movefile = wp_handle_upload( $file, array(
```

### 🔵 LFI — `picture-gallery.php:543` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/picture-gallery.php
+++ b/picture-gallery.php
@@ -543 +543 @@
+				// FIX: use an allowlist; validate_file($mime_type) and restrict to a known base dir
 				$mime_type = isset( $uploaded_file['tmp_name'] ) ? $finfo->file( $uploaded_file['tmp_name'] ) : '';
```

## Cross-verified false positives

### ⚫ SSRF — `inc/shortcodes.php:1150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -1150 +1150 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response   = wp_remote_get( 'https://www.google.com/recaptcha/api/siteverify' . '?secret=' . $options['recaptchaSecret'] . '&response=' . $recaptcha_response );
```

### ⚫ FILE_UPLOAD — `inc/shortcodes.php:1200` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -1200 +1200 @@
+    // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
     $errorUp = self::handle_upload( $_FILES[ 'fileselect' ], $newpath ); // handle trough wp_handle_upload()
```

### ⚫ LFI — `picture-gallery.php:583` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/picture-gallery.php
+++ b/picture-gallery.php
@@ -583 +583 @@
+				// FIX: use an allowlist; validate_file($rawdata) and restrict to a known base dir
 				$rawdata = file_get_contents('php://input');
```

### ⚫ XSS — `inc/shortcodes.php:1306` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/shortcodes.php
+++ b/inc/shortcodes.php
@@ -1306 +1306 @@
+            // FIX: esc_html( $categories )   /* or esc_attr / wp_kses_post depending on context */
             $categories = '<div class="field><label for="category">' . esc_html__( 'Category', 'picture-gallery' ) . ' </label> ' . wp_dropdown_categories( 'show_count=0&echo=0&name=category&hide_empty=0&class=ui+dropdown&selected=' . ( isset( $_POST['category'] ) ? intval( sanitize_text_field( wp_unslash( $_POST['category'] ) ) ) : 0 ) ) . '</div>';
```

---

```
======================================
Round Summary

Target:          picture-gallery
Version:         1.6.6
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      $movefile = wp_handle_upload( $file, array( 'test_form' => false ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
