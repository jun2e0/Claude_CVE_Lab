# Vulnerability Scan Report — `featured-image-generator` v1.3.4

- Generated: 2026-08-12 00:42:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b98a7022e68ce70e9a4148f5631a237c4dbb66535300b088990150bb377c7794`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 6 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `admin/class-featured-image-generator-admin.php:504` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [second-order stored->read]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/admin/class-featured-image-generator-admin.php
+++ b/admin/class-featured-image-generator-admin.php
@@ -504 +504 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $file_array['tmp_name'] = download_url( $url );
```

### 🟢 PATH_TRAVERSAL — `admin/class-featured-image-generator-admin.php:521` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/admin/class-featured-image-generator-admin.php
+++ b/admin/class-featured-image-generator-admin.php
@@ -521 +521 @@
+// FIX: sanitize_file_name( basename( $move_new_file ) ) + base-dir containment check
 if( $move_new_file = @ copy( $file_array['tmp_name'], $new_file ) ) {
```

### 🟢 FILE_DELETE — `admin/class-featured-image-generator-admin.php:523` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/class-featured-image-generator-admin.php
+++ b/admin/class-featured-image-generator-admin.php
@@ -523 +523 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink( $file_array['tmp_name'] );
```

### 🟢 OPTIONS_WRITE — `admin/class-featured-image-generator-admin.php:534` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-featured-image-generator-admin.php
+++ b/admin/class-featured-image-generator-admin.php
@@ -534 +534 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'fig_downloaded', $downloaded );
```

### 🟢 PATH_TRAVERSAL — `admin/class-featured-image-generator-admin.php:537` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/class-featured-image-generator-admin.php
+++ b/admin/class-featured-image-generator-admin.php
@@ -537 +537 @@
+// FIX: sanitize_file_name( basename( $file_array['tmp_name'] ) ) + base-dir containment check
 @unlink( $file_array['tmp_name'] );
```

### 🟢 FILE_DELETE — `admin/class-featured-image-generator-admin.php:537` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [second-order stored->read]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/class-featured-image-generator-admin.php
+++ b/admin/class-featured-image-generator-admin.php
@@ -537 +537 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink( $file_array['tmp_name'] );
```

### 🔶 FILE_UPLOAD — `admin/class-featured-image-generator-admin.php:491` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in fig_save_image (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `admin/class-featured-image-generator-admin.php:597` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/admin/class-featured-image-generator-admin.php
+++ b/admin/class-featured-image-generator-admin.php
@@ -597 +597 @@
+// FIX: sanitize_file_name( basename( $new_file ) ) + base-dir containment check
 file_put_contents($new_file, $fileData);
```

### ⚫ FILE_UPLOAD — `admin/class-featured-image-generator-admin.php:601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 3 engines agree input reaches media_handle_sideload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-featured-image-generator-admin.php
+++ b/admin/class-featured-image-generator-admin.php
@@ -601 +601 @@
-			$media_id = media_handle_sideload( $file_array, $_POST['post_id'], '' ); 
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
+			$media_id = media_handle_sideload( $file_array, $_POST['post_id'], '' );
```

---

```
======================================
Round Summary

Target:          featured-image-generator
Version:         1.3.4
Finding:         file_upload via download_url
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 2
Root Cause:      $file_array['tmp_name'] = download_url( $url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
