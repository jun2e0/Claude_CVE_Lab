# Vulnerability Scan Report — `widget-options` v4.2.5

- Generated: 2026-07-29 05:17:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `294f5f0ff4fc415086a46b49373afb576afdabf59a821f24ec7a527820260c89`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/admin/notices.php:164` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/notices.php
+++ b/includes/admin/notices.php
@@ -164 +164 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request = wp_remote_post(
```

### 🟢 LFI — `includes/admin/import-export.php:423` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/includes/admin/import-export.php
+++ b/includes/admin/import-export.php
@@ -423 +423 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = implode('', file($file_data['file']));
```

### 🟢 PATH_TRAVERSAL — `includes/admin/import-export.php:427` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/admin/import-export.php
+++ b/includes/admin/import-export.php
@@ -427 +427 @@
+// FIX: sanitize_file_name( basename( $file_data['file'] ) ) + base-dir containment check
 unlink($file_data['file']);
```

### 🔵 FILE_UPLOAD — `includes/admin/import-export.php:397` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/import-export.php
+++ b/includes/admin/import-export.php
@@ -397 +397 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$file_data = wp_handle_upload($uploaded_file, array(
```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/import-export.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/import-export.php
+++ b/includes/admin/import-export.php
@@ -120 +120 @@
+						// FIX: esc_html( $_SERVER['PHP_SELF'] )   /* or esc_attr / wp_kses_post depending on context */
 						<form action="<?php echo esc_url(admin_url(basename($_SERVER['PHP_SELF']))); ?>" method="GET">
```

### ⚫ XSS — `includes/admin/import-export.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/import-export.php
+++ b/includes/admin/import-export.php
@@ -121 +121 @@
+							// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="page" value="<?php echo (isset($_GET['page'])) ? sanitize_text_field($_GET['page']) : 'widgetopts_migrator_settings'; ?>" />
```

### ⚫ XSS — `includes/admin/import-export.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/import-export.php
+++ b/includes/admin/import-export.php
@@ -139 +139 @@
+							// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="hidden" name="page" value="<?php echo (isset($_GET['page'])) ? sanitize_text_field($_GET['page']) : 'widgetopts_migrator_settings'; ?>" />
```

### ⚫ XSS — `includes/admin/welcome.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/welcome.php
+++ b/includes/admin/welcome.php
@@ -62 +62 @@
+				// FIX: esc_html( $selected )   /* or esc_attr / wp_kses_post depending on context */
 				<a class="nav-tab <?php echo $selected == 'widget-opts-getting-started' ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url(admin_url(add_query_arg(array('page' => 'widget-opts-getting-started'), 'index.php'))); ?>">
```

### ⚫ XSS — `includes/snippets/class-snippets-admin.php:542` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/snippets/class-snippets-admin.php
+++ b/includes/snippets/class-snippets-admin.php
@@ -542 +542 @@
+            // FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
             <textarea name="widgetopts_snippet_code" id="widgetopts_snippet_code" class="large-text code" rows="20" style="font-family: 'Courier New', Consolas, Monaco, monospace; font-size: 14px; line-height: 1.6; padding: 15px; background: #f9f9f9; border: 1px solid #dcdcde; border-radius: 4px; color: #1d2327; tab-size: 4;"><?php echo esc_textarea($code); ?></textarea>
```

---

```
======================================
Round Summary

Target:          widget-options
Version:         4.2.5
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 5
Root Cause:      $request = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
