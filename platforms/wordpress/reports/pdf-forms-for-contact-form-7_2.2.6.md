# Vulnerability Scan Report — `pdf-forms-for-contact-form-7` v2.2.6

- Generated: 2026-08-04 11:59:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `abe22de1fd78ff1e0df7bb02a49db5bad76fe7621d6346d223379312faafd3fa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚪ needs_review | 6 |

## Findings (candidates / confirmed)

### ⚪ PATH_TRAVERSAL — `pdf-forms-for-contact-form-7.php:569` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pdf-forms-for-contact-form-7.php
+++ b/pdf-forms-for-contact-form-7.php
@@ -569 +569 @@
+				// FIX: sanitize_file_name( basename( $filepath ) ) + base-dir containment check
 				if( copy( $filepath, $temp_filepath ) === FALSE )
```

### ⚪ PATH_TRAVERSAL — `pdf-forms-for-contact-form-7.php:890` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pdf-forms-for-contact-form-7.php
+++ b/pdf-forms-for-contact-form-7.php
@@ -890 +890 @@
+						// FIX: sanitize_file_name( basename( $sourcepath ) ) + base-dir containment check
 						if( copy( $sourcepath, $filepath ) )
```

### ⚪ PATH_TRAVERSAL — `pdf-forms-for-contact-form-7.php:919` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pdf-forms-for-contact-form-7.php
+++ b/pdf-forms-for-contact-form-7.php
@@ -919 +919 @@
+			// FIX: sanitize_file_name( basename( $filepath ) ) + base-dir containment check
 			if( file_put_contents( $filepath, $body ) === false || ! is_file( $filepath ) )
```

### ⚪ PATH_TRAVERSAL — `pdf-forms-for-contact-form-7.php:1154` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pdf-forms-for-contact-form-7.php
+++ b/pdf-forms-for-contact-form-7.php
@@ -1154 +1154 @@
+								// FIX: sanitize_file_name( basename( $filepath ) ) + base-dir containment check
 								if( file_put_contents( $filepath, $parsed['data'] ) === false || ! is_file( $filepath ) )
```

### ⚪ PATH_TRAVERSAL — `pdf-forms-for-contact-form-7.php:1553` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pdf-forms-for-contact-form-7.php
+++ b/pdf-forms-for-contact-form-7.php
@@ -1553 +1553 @@
+								// FIX: sanitize_file_name( basename( $filepath ) ) + base-dir containment check
 								copy( $filepath, $destfile );
```

### ⚪ FILE_UPLOAD — `pdf-forms-for-contact-form-7.php:2373` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/pdf-forms-for-contact-form-7.php
+++ b/pdf-forms-for-contact-form-7.php
@@ -2373 +2373 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$new_attachment_id = wp_insert_attachment( $attachment, $filepath, $attachment_id );
```

### 🔶 BROKEN_ACCESS_CONTROL — `pdf-forms-for-contact-form-7.php:1678` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wp_ajax_get_attachment_info is [ANY-LOGGED-IN? | HIGH] with guard=wpcf7-pdf-forms-ajax-nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pdf-forms-for-contact-form-7
Version:         2.2.6
Finding:         path_traversal via copy
Status:          needs_review
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      if( copy( $filepath, $temp_filepath ) === FALSE )
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
