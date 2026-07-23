# Vulnerability Scan Report — `post-snippets` v4.2.1

- Generated: 2026-07-23 07:42:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4370f917ae4c4c70b42872d7185ec7bf5fc69496f13ae76fed7d50f5cd661582`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `src/PostSnippets/ImportExport.php:124` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/PostSnippets/ImportExport.php
+++ b/src/PostSnippets/ImportExport.php
@@ -124 +124 @@
+            // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
             $file = wp_handle_upload($_FILES['postsnippets_import_file']);
```

### 🔵 PATH_TRAVERSAL — `src/PostSnippets/ImportExport.php:151` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/PostSnippets/ImportExport.php
+++ b/src/PostSnippets/ImportExport.php
@@ -151 +151 @@
+                    // FIX: sanitize_file_name( basename( $file['file'] ) ) + base-dir containment check
                     unlink($file['file']);
```

### ⚪ DESERIALIZE — `src/PostSnippets/Edit.php:371` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/PostSnippets/Edit.php
+++ b/src/PostSnippets/Edit.php
@@ -371 +371 @@
+                                        // FIX: json_decode($group_list) OR unserialize($group_list, ['allowed_classes' => false])
                                         $group_list = maybe_unserialize( self::get_data('snippet_group') );
```

## Cross-verified false positives

### ⚫ XSS — `freemius/includes/class-freemius.php:25444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/includes/class-freemius.php
+++ b/freemius/includes/class-freemius.php
@@ -25444 +25444 @@
+            // FIX: esc_html( $tabs_html )   /* or esc_attr / wp_kses_post depending on context */
             echo substr( trim( $tabs_html ), 0, - 6 );
```

### ⚫ XSS — `freemius/templates/contact.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('freemius'), not plugin-authored attack surface. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/freemius/templates/contact.php
+++ b/freemius/templates/contact.php
@@ -82 +82 @@
+					// FIX: esc_html( $query_params )   /* or esc_attr / wp_kses_post depending on context */
 					src = base_url + '/contact/?<?php echo http_build_query($query_params) ?>#' + encodeURIComponent(document.location.href),
```

### ⚫ XSS — `src/PostSnippets/Edit.php:717` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PostSnippets/Edit.php
+++ b/src/PostSnippets/Edit.php
@@ -717 +717 @@
+                // FIX: esc_html( $snippet_title )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="text" name="snippet_title" size="30" value="<?php echo esc_attr( $snippet_title ); ?>" id="title" spellcheck="true" autocomplete="off" placeholder = "<?php echo esc_html($title_placeholder); ?>"/>
```

### ⚫ XSS — `src/PostSnippets/Edit.php:813` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PostSnippets/Edit.php
+++ b/src/PostSnippets/Edit.php
@@ -813 +813 @@
+                // FIX: esc_html( $snippet_content )   /* or esc_attr / wp_kses_post depending on context */
                 <textarea name="snippet_content" id="ps_code_editor"><?php echo esc_html(  stripslashes( $snippet_content ) ) ?></textarea>
```

### ⚫ XSS — `src/PostSnippets/Edit.php:893` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PostSnippets/Edit.php
+++ b/src/PostSnippets/Edit.php
@@ -893 +893 @@
+                            // FIX: esc_html( $snippet_vars )   /* or esc_attr / wp_kses_post depending on context */
                             ><?php echo esc_html( $snippet_vars ) ?></textarea>
```

### ⚫ SQLI — `src/PostSnippets/Edit.php:977` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PostSnippets/Edit.php
+++ b/src/PostSnippets/Edit.php
@@ -977 +977 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $data )   /* never interpolate raw */
             $data = $wpdb->get_var($wpdb->prepare("SELECT $column FROM ".$wpdb->prefix.\PostSnippets::TABLE_NAME." WHERE ID = %d", self::$snippet_id));
```

### ⚫ XSS — `src/PostSnippets/PSallSnippets.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PostSnippets/PSallSnippets.php
+++ b/src/PostSnippets/PSallSnippets.php
@@ -113 +113 @@
+                        // FIX: esc_html( $_REQUEST['status'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="1" <?php echo esc_attr((1 == ($_REQUEST['status'] ?? '')) ? " selected" : ''); ?>>
```

### ⚫ XSS — `src/PostSnippets/PSallSnippets.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/PostSnippets/PSallSnippets.php
+++ b/src/PostSnippets/PSallSnippets.php
@@ -115 +115 @@
+                        // FIX: esc_html( $_REQUEST['status'] )   /* or esc_attr / wp_kses_post depending on context */
                         <option value="0" <?php echo esc_attr((0 == ($_REQUEST['status'] ?? '')) ? " selected" : ''); ?>>
```

---

```
======================================
Round Summary

Target:          post-snippets
Version:         4.2.1
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 8
Root Cause:      $file = wp_handle_upload($_FILES['postsnippets_import_file']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
