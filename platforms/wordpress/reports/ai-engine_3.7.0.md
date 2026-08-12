# Vulnerability Scan Report — `ai-engine` v3.7.0

- Generated: 2026-08-12 05:18:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `647e443f48641a5dec03a95ab8b5430f552097040f955b3c0bbf959e236def5c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 9 |
| ⚫ likely_false_positive | 7 |

> Knowledge base has 15 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 LFI — `classes/rest.php:1308` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/rest.php
+++ b/classes/rest.php
@@ -1308 +1308 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = file_get_contents( $filename );
```

### 🟢 OPTIONS_WRITE — `classes/rest.php:1709` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/rest.php
+++ b/classes/rest.php
@@ -1709 +1709 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'mwai_templates', $templates_option );
```

### 🟢 OPTIONS_WRITE — `classes/rest.php:1742` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/rest.php
+++ b/classes/rest.php
@@ -1742 +1742 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'mwai_templates', $templates_option );
```

### 🟢 OPTIONS_WRITE — `common/rest.php:161` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/common/rest.php
+++ b/common/rest.php
@@ -161 +161 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $success = update_option( $name, $value );
```

### 🟢 FILE_UPLOAD — `labs/mcp.php:1251` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches media_handle_sideload

**Suggested fix (diff):**

```diff
--- a/labs/mcp.php
+++ b/labs/mcp.php
@@ -1251 +1251 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_sideload( $file, 0, $data['description'] );
```

### 🔵 OPEN_REDIRECT — `labs/mcp-oauth.php:471` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/labs/mcp-oauth.php
+++ b/labs/mcp-oauth.php
@@ -471 +471 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
       wp_redirect( $this->append_params( $redirect_uri, $params ) );
```

### 🔵 OPEN_REDIRECT — `labs/mcp-oauth.php:496` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/labs/mcp-oauth.php
+++ b/labs/mcp-oauth.php
@@ -496 +496 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
     wp_redirect( $this->append_params( $redirect_uri, $params ) );
```

### ⚪ CONTENT_DELETE — `classes/modules/files.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -53 +53 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         $this->wpdb->delete( $this->table_filemeta, [ 'file_id' => $file->id ] );
```

### ⚪ PATH_TRAVERSAL — `classes/modules/files.php:55` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -55 +55 @@
+          // FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
           unlink( $file->path );
```

### ⚪ FILE_DELETE — `classes/modules/files.php:55` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -55 +55 @@
+          // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
           unlink( $file->path );
```

### ⚪ CONTENT_DELETE — `classes/modules/files.php:739` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -739 +739 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         $this->wpdb->delete( $this->table_files, [ 'refId' => $file['refId'] ] );
```

### ⚪ CONTENT_DELETE — `classes/modules/files.php:740` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -740 +740 @@
+        // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
         $this->wpdb->delete( $this->table_filemeta, [ 'file_id' => $file['id'] ] );
```

### ⚪ PATH_TRAVERSAL — `classes/modules/files.php:742` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -742 +742 @@
+          // FIX: sanitize_file_name( basename( $file['path'] ) ) + base-dir containment check
           unlink( $file['path'] );
```

### ⚪ FILE_DELETE — `classes/modules/files.php:742` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -742 +742 @@
+          // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
           unlink( $file['path'] );
```

### ⚪ CONTENT_DELETE — `classes/modules/tasks.php:407` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb_delete`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/tasks.php
+++ b/classes/modules/tasks.php
@@ -407 +407 @@
+    // FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
     $result = $this->wpdb->delete( $this->table_tasks, [ 'task_name' => $task_name ] );
```

### ⚪ LFI — `labs/mcp-oauth.php:305` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/labs/mcp-oauth.php
+++ b/labs/mcp-oauth.php
@@ -305 +305 @@
+        // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
         return $this->oauth_error( 'invalid_redirect_uri', "redirect_uri must include a scheme: {$uri}", 400 );
```

### 🔶 BROKEN_ACCESS_CONTROL — `common/news.php:68` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler admin_notices_news is [ANY-LOGGED-IN? | CRITICAL] with guard=meowapps_news and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `classes/modules/files.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -44 +44 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $file )   /* never interpolate raw */
         $file = $this->wpdb->get_row( $this->wpdb->prepare(
```

### ⚫ SQLI — `classes/modules/files.php:116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -116 +116 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $file )   /* never interpolate raw */
       $file = $this->wpdb->get_row( $this->wpdb->prepare(
```

### ⚫ SQLI — `classes/modules/files.php:203` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -203 +203 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $file )   /* never interpolate raw */
       $file = $this->wpdb->get_row( $this->wpdb->prepare(
```

### ⚫ SQLI — `classes/modules/files.php:369` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -369 +369 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $file )   /* never interpolate raw */
     $file = $this->wpdb->get_row( $this->wpdb->prepare(
```

### ⚫ SQLI — `classes/modules/files.php:629` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -629 +629 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $file )   /* never interpolate raw */
       $file = $this->wpdb->get_row( $this->wpdb->prepare(
```

### ⚫ SQLI — `classes/modules/files.php:732` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -732 +732 @@
+    // FIX: $wpdb->prepare( "... WHERE col = %s", $files )   /* never interpolate raw */
     $files = $this->wpdb->get_results( $this->wpdb->prepare( $query, $params ), ARRAY_A );
```

### ⚫ BROKEN_ACCESS_CONTROL — `classes\rest.php:443` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `REST $this->namespace /start_session -> rest_start_session`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). engine8 sweep: entry point REST $this->namespace /start_session reaches rest_start_session() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ai-engine
Version:         3.7.0
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      17  FalsePositives(x-verified): 7
Root Cause:      $data = file_get_contents( $filename );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
