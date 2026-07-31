# Vulnerability Scan Report — `user-submitted-posts` v20260608

- Generated: 2026-07-31 15:01:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e51fe08e5a5183c25e572027f6896a469256bbcaf1c8ac4a83d649e9e62b19ab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `user-submitted-posts.php:560` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/user-submitted-posts.php
+++ b/user-submitted-posts.php
@@ -560 +560 @@
+		// FIX: use an allowlist; validate_file($recaptcha) and restrict to a known base dir
 		$recaptcha = file_get_contents('https://www.google.com/recaptcha/api/siteverify?secret='. $private .'&response='. $response);
```

### 🟠 LFI — `user-submitted-posts.php:569` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/user-submitted-posts.php
+++ b/user-submitted-posts.php
@@ -569 +569 @@
+		// FIX: use an allowlist; validate_file($_POST['g-recaptcha-response']) and restrict to a known base dir
 		if (isset($_POST['g-recaptcha-response'])) return require_once(USP_PATH .'recaptcha/connect.php');
```

### 🟠 LFI — `user-submitted-posts.php:1183` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $file_count/$files/$newPost/$post_id)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/user-submitted-posts.php
+++ b/user-submitted-posts.php
@@ -1183 +1183 @@
+				// FIX: use an allowlist; validate_file($file_local) and restrict to a known base dir
 				$file_local = file_get_contents($files['tmp_name'][$i]);
```

### 🟢 PATH_TRAVERSAL — `user-submitted-posts.php:1239` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file_count/$files/$newPost/$post_id)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/user-submitted-posts.php
+++ b/user-submitted-posts.php
@@ -1239 +1239 @@
+// FIX: sanitize_file_name( basename( $ext ) ) + base-dir containment check
 if (in_array(strtolower($ext), array('jpg', 'jpeg', 'jpe', 'gif', 'png', 'bmp', 'tif', 'tiff', 'ico', 'webp', 'heic', 'heif', 'svg'))) $bytes = file_put_contents($file, $file_local);
```

### 🟢 FILE_UPLOAD — `user-submitted-posts.php:1273` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file_count/$files/$newPost/$post_id)]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/user-submitted-posts.php
+++ b/user-submitted-posts.php
@@ -1273 +1273 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attach_id = wp_insert_attachment($attachment, $file, $post_id);
```

### 🟢 FILE_DELETE — `user-submitted-posts.php:1293` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $file_count/$files/$newPost/$post_id)]: taint reaches wp_delete_attachment

**Suggested fix (diff):**

```diff
--- a/user-submitted-posts.php
+++ b/user-submitted-posts.php
@@ -1293 +1293 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_attachment($attach_id);
```

### 🟢 CONTENT_DELETE — `user-submitted-posts.php:1295` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. CONTENT_DELETE candidate via dataflow [interprocedural (param $file_count/$files/$newPost/$post_id)]: taint reaches wp_delete_post

**Suggested fix (diff):**

```diff
--- a/user-submitted-posts.php
+++ b/user-submitted-posts.php
@@ -1295 +1295 @@
+// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 wp_delete_post($post_id, true);
```

### ⚪ XSS — `library/plugin-display.php:56` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library/plugin-display.php
+++ b/library/plugin-display.php
@@ -56 +56 @@
+						// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="toggle<?php if (isset($_GET['settings-updated'])) echo ' default-hidden'; ?>">
```

### ⚪ XSS — `library/plugin-display.php:81` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library/plugin-display.php
+++ b/library/plugin-display.php
@@ -81 +81 @@
+						// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="toggle<?php if (!isset($_GET['settings-updated'])) echo ' default-hidden'; ?>">
```

### ⚪ XSS — `library/plugin-display.php:843` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library/plugin-display.php
+++ b/library/plugin-display.php
@@ -843 +843 @@
+						// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="toggle<?php if (isset($_GET['settings-updated'])) echo ' default-hidden'; ?>">
```

## Cross-verified false positives

### ⚫ SSRF — `user-submitted-posts.php:598` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/user-submitted-posts.php
+++ b/user-submitted-posts.php
@@ -598 +598 @@
+// FIX: wp_http_validate_url( $verify ) + host allowlist before the request
 $verify = wp_remote_post('https://challenges.cloudflare.com/turnstile/v0/siteverify', $headers);
```

### ⚫ OPEN_REDIRECT — `user-submitted-posts.php:506` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/user-submitted-posts.php
+++ b/user-submitted-posts.php
@@ -506 +506 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 		wp_redirect(esc_url_raw($redirect));
```

---

```
======================================
Round Summary

Target:          user-submitted-posts
Version:         20260608
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 2
Root Cause:      $recaptcha = file_get_contents('https://www.google.com/recaptcha/api/siteverify?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
