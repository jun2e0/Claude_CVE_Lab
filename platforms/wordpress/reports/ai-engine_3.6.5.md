# Vulnerability Scan Report — `ai-engine` v3.6.5

- Generated: 2026-07-30 05:28:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `605bcb77811336ffec4aa7fcf628858622acc1755d5fa5b52e92930488eeb7be`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟢 LFI — `classes/rest.php:1303` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/rest.php
+++ b/classes/rest.php
@@ -1303 +1303 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = file_get_contents( $filename );
```

### 🟢 FILE_UPLOAD — `labs/mcp.php:1221` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `media_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches media_handle_sideload

**Suggested fix (diff):**

```diff
--- a/labs/mcp.php
+++ b/labs/mcp.php
@@ -1221 +1221 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = media_handle_sideload( $file, 0, $data['description'] );
```

### 🔵 OPEN_REDIRECT — `labs/mcp-oauth.php:440` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/labs/mcp-oauth.php
+++ b/labs/mcp-oauth.php
@@ -440 +440 @@
+      // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
       wp_redirect( $this->append_params( $redirect_uri, $params ) );
```

### 🔵 OPEN_REDIRECT — `labs/mcp-oauth.php:465` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=yes. 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/labs/mcp-oauth.php
+++ b/labs/mcp-oauth.php
@@ -465 +465 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
     wp_redirect( $this->append_params( $redirect_uri, $params ) );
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

### ⚪ SQLI — `classes/modules/files.php:526` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/modules/files.php
+++ b/classes/modules/files.php
@@ -526 +526 @@
+      // FIX: $wpdb->prepare( "... WHERE col = %s", $metadata )   /* never interpolate raw */
       $metadata = $this->wpdb->get_results( $sql, ARRAY_A );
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

### ⚪ LFI — `labs/mcp-oauth.php:274` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/labs/mcp-oauth.php
+++ b/labs/mcp-oauth.php
@@ -274 +274 @@
+        // FIX: use an allowlist; validate_file($this) and restrict to a known base dir
         return $this->oauth_error( 'invalid_redirect_uri', "redirect_uri must include a scheme: {$uri}", 400 );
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

---

```
======================================
Round Summary

Target:          ai-engine
Version:         3.6.5
Finding:         lfi via file_get_contents
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 6
Root Cause:      $data = file_get_contents( $filename );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
