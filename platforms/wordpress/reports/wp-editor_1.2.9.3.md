# Vulnerability Scan Report — `wp-editor` v1.2.9.3

- Generated: 2026-07-24 03:19:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7d94a1b38d72c3f07a67693f1b9527c5dcc39431db4aa4ecc2c34a2ec330d36b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 10 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `classes/WPEditorBrowser.php:271` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -271 +271 @@
+          // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
           move_uploaded_file( $_FILES["file-0"]["tmp_name"], $current_theme_root . $directory . $_FILES["file-0"]["name"] );
```

### 🟠 FILE_UPLOAD — `classes/WPEditorBrowser.php:333` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -333 +333 @@
+          // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
           move_uploaded_file( $_FILES["file-0"]["tmp_name"], $complete_directory . $_FILES["file-0"]["name"] );
```

### 🟠 PATH_TRAVERSAL — `classes/WPEditorLog.php:12` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorLog.php
+++ b/classes/WPEditorLog.php
@@ -12 +12 @@
+        // FIX: sanitize_file_name( basename( $filename ) ) + base-dir containment check
         file_put_contents( $filename, $header . $data, FILE_APPEND );
```

### 🟢 LFI — `classes/WPEditorBrowser.php:73` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $contents/$dir)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -73 +73 @@
+// FIX: use an allowlist; validate_file($output['content']) and restrict to a known base dir
 $output['content'] = file_get_contents( $dir );
```

### 🟢 LFI — `classes/WPEditorBrowser.php:130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $contents/$dir)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -130 +130 @@
+// FIX: use an allowlist; validate_file($output[ $i ]) and restrict to a known base dir
 $output[ $i ]['content'] = file_get_contents( $dir );
```

### 🟢 HEADER_INJECTION — `classes/WPEditorBrowser.php:369` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $theme_name)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -369 +369 @@
+// FIX: strip CR/LF and sanitize before header( $theme_name )
 header( 'Content-Disposition: attachment; filename="' . $theme_name . '.zip' . '"');
```

### 🟢 HEADER_INJECTION — `classes/WPEditorBrowser.php:374` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $theme_name)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -374 +374 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header( 'Content-Length: ' . filesize( $filename ) );
```

### 🟢 LFI — `classes/WPEditorBrowser.php:377` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $theme_name)]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -377 +377 @@
+// FIX: use an allowlist; validate_file($filename) and restrict to a known base dir
 readfile( $filename );
```

### 🟢 PATH_TRAVERSAL — `classes/WPEditorBrowser.php:378` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $theme_name)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -378 +378 @@
+// FIX: sanitize_file_name( basename( $filename ) ) + base-dir containment check
 unlink( $filename );
```

### 🟢 LFI — `classes/WPEditorBrowser.php:406` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file_path)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -406 +406 @@
+// FIX: use an allowlist; validate_file($content) and restrict to a known base dir
 $content = file_get_contents( $file_path );
```

### 🟢 HEADER_INJECTION — `classes/WPEditorBrowser.php:412` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $file_path)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -412 +412 @@
+// FIX: strip CR/LF and sanitize before header( $filesize )
 header( 'Content-Length: ' . $filesize );
```

### 🟢 XSS — `classes/WPEditorBrowser.php:417` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $file_path)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorBrowser.php
+++ b/classes/WPEditorBrowser.php
@@ -417 +417 @@
+// FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
 echo $content;
```

### 🔵 LFI — `classes/WPEditorAjax.php:125` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorAjax.php
+++ b/classes/WPEditorAjax.php
@@ -125 +125 @@
+							// FIX: use an allowlist; validate_file($real_file) and restrict to a known base dir
 							if ( file_get_contents( $real_file ) === $new_content ) {
```

### 🔵 PATH_TRAVERSAL — `classes/WPEditorAjax.php:130` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fwrite, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorAjax.php
+++ b/classes/WPEditorAjax.php
@@ -130 +130 @@
+								// FIX: sanitize_file_name( basename( $f ) ) + base-dir containment check
 								fwrite( $f, $new_content );
```

### 🔵 LFI — `classes/WPEditorPlugins.php:66` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorPlugins.php
+++ b/classes/WPEditorPlugins.php
@@ -66 +66 @@
+      // FIX: use an allowlist; validate_file($real_file) and restrict to a known base dir
       if ( file_get_contents( $real_file ) === $new_content ) {
```

### 🔵 PATH_TRAVERSAL — `classes/WPEditorPlugins.php:71` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fwrite, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorPlugins.php
+++ b/classes/WPEditorPlugins.php
@@ -71 +71 @@
+        // FIX: sanitize_file_name( basename( $f ) ) + base-dir containment check
         fwrite( $f, $new_content );
```

### 🔵 LFI — `classes/WPEditorPlugins.php:77` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorPlugins.php
+++ b/classes/WPEditorPlugins.php
@@ -77 +77 @@
+    // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
     $content = file_get_contents( $real_file );
```

### 🔵 PATH_TRAVERSAL — `classes/WPEditorPlugins.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches file_put_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorPlugins.php
+++ b/classes/WPEditorPlugins.php
@@ -113 +113 @@
+              // FIX: sanitize_file_name( basename( $slash ) ) + base-dir containment check
               if ( file_put_contents( WP_PLUGIN_DIR . $slash . $folder . $slash . $file, $content ) ) {
```

### 🔵 LFI — `classes/WPEditorThemes.php:109` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorThemes.php
+++ b/classes/WPEditorThemes.php
@@ -109 +109 @@
+      // FIX: use an allowlist; validate_file($real_file) and restrict to a known base dir
       if ( file_get_contents( $real_file ) === $new_content ) {
```

### 🔵 PATH_TRAVERSAL — `classes/WPEditorThemes.php:114` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fwrite, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorThemes.php
+++ b/classes/WPEditorThemes.php
@@ -114 +114 @@
+        // FIX: sanitize_file_name( basename( $f ) ) + base-dir containment check
         fwrite( $f, $new_content );
```

### 🔵 LFI — `classes/WPEditorThemes.php:120` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorThemes.php
+++ b/classes/WPEditorThemes.php
@@ -120 +120 @@
+    // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
     $content = file_get_contents( $real_file );
```

### 🔵 PATH_TRAVERSAL — `classes/WPEditorThemes.php:155` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches file_put_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorThemes.php
+++ b/classes/WPEditorThemes.php
@@ -155 +155 @@
+              // FIX: sanitize_file_name( basename( $slash ) ) + base-dir containment check
               if ( file_put_contents( get_theme_root() . $slash . $folder . $slash . $file, $content ) ) {
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `classes/WPEditorPlugins.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorPlugins.php
+++ b/classes/WPEditorPlugins.php
@@ -114 +114 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $folder, home_url() ) )
                 wp_redirect( admin_url() . 'plugins.php?page=wpeditor_plugin&create-plugin=success&file=' . $folder . $slash . $file );
```

### ⚫ OPEN_REDIRECT — `classes/WPEditorThemes.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorThemes.php
+++ b/classes/WPEditorThemes.php
@@ -156 +156 @@
+                // FIX: wp_safe_redirect( wp_validate_redirect( $folder, home_url() ) )
                 wp_redirect( admin_url() . 'themes.php?page=wpeditor_themes&create-theme=success&file=' . $folder . $slash . $file );
```

### ⚫ XSS — `classes/WPEditorAjax.php:223` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/WPEditorAjax.php
+++ b/classes/WPEditorAjax.php
@@ -223 +223 @@
+		// FIX: esc_html( $dir )   /* or esc_attr / wp_kses_post depending on context */
 		echo wp_json_encode( WPEditorBrowser::get_files_and_folders( $dir, $contents, $type ) );
```

---

```
======================================
Round Summary

Target:          wp-editor
Version:         1.2.9.3
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      22  FalsePositives(x-verified): 3
Root Cause:      move_uploaded_file( $_FILES["file-0"]["tmp_name"], $current_theme_root . $direct
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
