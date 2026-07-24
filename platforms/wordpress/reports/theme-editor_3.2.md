# Vulnerability Scan Report — `theme-editor` v3.2

- Generated: 2026-07-24 08:52:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `220822810d387fe876914e6426c59aad0d41a2b712782081ca461cf77101bcb1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 7 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 15 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟢 LFI — `app/model/model.php:172` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/app/model/model.php
+++ b/app/model/model.php
@@ -172 +172 @@
+// FIX: use an allowlist; validate_file($f) and restrict to a known base dir
 $f = fopen( $real_file, 'w+' );
```

### 🟢 XSS — `app/model/model.php:248` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/model/model.php
+++ b/app/model/model.php
@@ -248 +248 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo $return;
```

### 🟢 XSS — `app/model/model.php:308` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/model/model.php
+++ b/app/model/model.php
@@ -308 +308 @@
+// FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
 echo $return;
```

### 🟢 LFI — `app/model/model.php:321` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/model/model.php
+++ b/app/model/model.php
@@ -321 +321 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = file_get_contents( $real_file );
```

### 🟢 SSRF — `includes/classes/ms_theme_editor_controller.php:36` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/classes/ms_theme_editor_controller.php
+++ b/includes/classes/ms_theme_editor_controller.php
@@ -36 +36 @@
+// FIX: wp_http_validate_url( $information ) + host allowlist before the request
 $information = wp_remote_get( $url, $parameter );
```

### 🟢 XSS — `includes/classes/ms_theme_editor_controller.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/classes/ms_theme_editor_controller.php
+++ b/includes/classes/ms_theme_editor_controller.php
@@ -47 +47 @@
+// FIX: esc_html( $information[ 'body' ] )   /* or esc_attr / wp_kses_post depending on context */
 echo $information[ 'body' ];
```

### 🟢 XSS — `ms_child_theme_editor.php:478` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/ms_child_theme_editor.php
+++ b/ms_child_theme_editor.php
@@ -478 +478 @@
+// FIX: esc_html( $extension )   /* or esc_attr / wp_kses_post depending on context */
 echo $extension;
```

### 🔵 LFI — `app/controller/plugin_controller.php:53` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/controller/plugin_controller.php
+++ b/app/controller/plugin_controller.php
@@ -53 +53 @@
+			// FIX: use an allowlist; validate_file($real_file) and restrict to a known base dir
 			if ( file_get_contents( $real_file ) === $new_content ) {
```

### 🔵 PATH_TRAVERSAL — `app/controller/plugin_controller.php:58` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches fwrite, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/controller/plugin_controller.php
+++ b/app/controller/plugin_controller.php
@@ -58 +58 @@
+				// FIX: sanitize_file_name( basename( $f ) ) + base-dir containment check
 				fwrite( $f, $new_content );
```

### 🔵 LFI — `app/model/model.php:168` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/model/model.php
+++ b/app/model/model.php
@@ -168 +168 @@
+					// FIX: use an allowlist; validate_file($real_file) and restrict to a known base dir
 					if ( file_get_contents( $real_file ) === $new_content ) {
```

### ⚪ XSS — `includes/forms/ms-tabs.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -9 +9 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	class="nav-tab <?php echo 'parent_child_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:16` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -16 +16 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		class="nav-tab <?php $this->maybe_disable(); echo 'query_selector_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:35` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -35 +35 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			class="nav-tab <?php $this->maybe_disable(); echo 'query_selector_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:43` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -43 +43 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			class="nav-tab <?php $this->maybe_disable(); echo 'query_selector_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:52` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -52 +52 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		class="nav-tab <?php $this->maybe_disable(); echo 'query_selector_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:62` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -62 +62 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		class="ms_three_tab nav-tab <?php $this->maybe_disable(); echo 'import_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:82` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -82 +82 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			class="ms_three_tab nav-tab <?php $this->maybe_disable(); echo 'import_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:91` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -91 +91 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			class=" ms_three_tab nav-tab <?php $this->maybe_disable(); echo 'import_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:101` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -101 +101 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		class=" ms_three_tab nav-tab <?php $this->maybe_disable(); echo 'import_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:108` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -108 +108 @@
+	// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 	class="nav-tab <?php $this->maybe_disable(); echo 'view_parnt_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:112` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -112 +112 @@
+	// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 	class="nav-tab <?php $this->maybe_disable(); echo 'view_child_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:116` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -116 +116 @@
+	// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 	<a id="ms_file_options" href="" class=" ms_six_tab nav-tab <?php $this->maybe_disable(); echo 'file_options' == $active_tab ? ' nav-tab-active' : ''; ?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:121` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -121 +121 @@
+	// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 	<a id="ms_file_image_options" href="" class="nav-tab <?php $this->maybe_disable();  echo 'ms_delete_image'==$active_tab ? ' nav-tab-active' : '';?>">
```

### ⚪ XSS — `includes/forms/ms-tabs.php:126` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/forms/ms-tabs.php
+++ b/includes/forms/ms-tabs.php
@@ -126 +126 @@
+	// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 	<a id="ms_create_new_file_options" href="" class="nav-tab <?php echo 'ms_create_new_file'== $active_tab ? ' nav-tab-active' : '';?>">
```

### ⚪ LFI — `ms_child_theme_editor.php:38` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ms_child_theme_editor.php
+++ b/ms_child_theme_editor.php
@@ -38 +38 @@
+        // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
         include_once( $file );
```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `app/model/model.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches fwrite, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/model/model.php
+++ b/app/model/model.php
@@ -173 +173 @@
+						// FIX: sanitize_file_name( basename( $save ) ) + base-dir containment check
 						$save = fwrite( $f, $new_content );
```

### ⚫ FILE_UPLOAD — `app/model/model.php:512` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/model/model.php
+++ b/app/model/model.php
@@ -512 +512 @@
+							// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 							move_uploaded_file( $_FILES["file-0"]["tmp_name"], $current_theme_root . $directory . $_FILES["file-0"]["name"] );
```

### ⚫ FILE_UPLOAD — `ms_child_theme_editor.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ms_child_theme_editor.php
+++ b/ms_child_theme_editor.php
@@ -414 +414 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						move_uploaded_file( $source, $destination );
```

### ⚫ FILE_UPLOAD — `ms_child_theme_editor.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ms_child_theme_editor.php
+++ b/ms_child_theme_editor.php
@@ -476 +476 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$ms_move = move_uploaded_file( $source, $destination );
```

### ⚫ LFI — `ms_child_theme_editor.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ms_child_theme_editor.php
+++ b/ms_child_theme_editor.php
@@ -127 +127 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		if ( file_exists( $file ) && ( $styles = @file_get_contents( $file ) ) ):
```

### ⚫ LFI — `ms_child_theme_editor.php:144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/ms_child_theme_editor.php
+++ b/ms_child_theme_editor.php
@@ -144 +144 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		if ( file_exists( $file ) && ( $styles = @file_get_contents( $file ) ) ):
```

---

```
======================================
Round Summary

Target:          theme-editor
Version:         3.2
Finding:         lfi via fopen
Status:          likely_true_positive_dataflow
Candidates:      25  FalsePositives(x-verified): 6
Root Cause:      $f = fopen( $real_file, 'w+' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
