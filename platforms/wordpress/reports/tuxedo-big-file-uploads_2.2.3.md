# Vulnerability Scan Report — `tuxedo-big-file-uploads` v2.2.3

- Generated: 2026-12-09 16:28:41Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9bc776101d3d93d5b51fedf4a5a744d1cb65711a967b38c53258d9945267d4e4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 4 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 FILE_DELETE — `tuxedo_big_file_uploads.php:539` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -539 +539 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink( $filePath );
```

### 🟢 FILE_DELETE — `tuxedo_big_file_uploads.php:601` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -601 +601 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink( $filePath );
```

### 🟢 OPTIONS_WRITE — `tuxedo_big_file_uploads.php:1906` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -1906 +1906 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( 'tuxbfu_settings', $settings );
```

### 🔵 XSS — `tuxedo_big_file_uploads.php:679` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth, capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -679 +679 @@
+                    // FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
                     echo apply_filters( "async_upload_{$type}", $id );
```

## Cross-verified false positives

### ⚫ XSS — `tuxedo_big_file_uploads.php:975` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -975 +975 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ XSS — `tuxedo_big_file_uploads.php:1003` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -1003 +1003 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode(
```

### ⚫ PATH_TRAVERSAL — `tuxedo_big_file_uploads.php:539` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -539 +539 @@
+// FIX: sanitize_file_name( basename( $filePath ) ) + base-dir containment check
 @unlink( $filePath );
```

### ⚫ PATH_TRAVERSAL — `tuxedo_big_file_uploads.php:601` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -601 +601 @@
+// FIX: sanitize_file_name( basename( $filePath ) ) + base-dir containment check
 @unlink( $filePath );
```

### ⚫ FILE_UPLOAD — `tuxedo_big_file_uploads.php:634` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** auth, capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches media_handle_upload, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -634 +634 @@
+                // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
                 $id = media_handle_upload( 'async-upload', $post_id, [], [
```

### ⚫ FILE_UPLOAD — `tuxedo_big_file_uploads.php:969` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `media_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches media_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/tuxedo_big_file_uploads.php
+++ b/tuxedo_big_file_uploads.php
@@ -969 +969 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         $attachment_id = media_handle_upload( 'async-upload', $post_id, $post_data, [
```

---

```
======================================
Round Summary

Target:          tuxedo-big-file-uploads
Version:         2.2.3
Finding:         file_delete via unlink
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 6
Root Cause:      @unlink( $filePath );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
