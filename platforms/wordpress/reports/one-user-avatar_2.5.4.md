# Vulnerability Scan Report — `one-user-avatar` v2.5.4

- Generated: 2026-07-28 00:59:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d83aacab680063f88799c9206654bc2ded0c31d76a5b9e3e970c5fd42169514e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/class-wp-user-avatar.php:549` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar.php
+++ b/includes/class-wp-user-avatar.php
@@ -549 +549 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$file = wp_handle_upload( $file, array(
```

### 🟠 FILE_UPLOAD — `includes/class-wp-user-avatar.php:598` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_insert_attachment with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar.php
+++ b/includes/class-wp-user-avatar.php
@@ -598 +598 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						$attachment_id = wp_insert_attachment( $attachment, $file );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class-wp-user-avatar-admin.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar-admin.php
+++ b/includes/class-wp-user-avatar-admin.php
@@ -192 +192 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 			wp_redirect( remove_query_arg( array( '_wp_http_referer', '_wpnonce' ), wp_unslash( $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ XSS — `includes/class-wp-user-avatar-list-table.php:175` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar-list-table.php
+++ b/includes/class-wp-user-avatar-list-table.php
@@ -175 +175 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( '<input type="hidden" name="orderby" value="%s" />', esc_attr( $_REQUEST['orderby'] ) );
```

### ⚫ XSS — `includes/class-wp-user-avatar-list-table.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar-list-table.php
+++ b/includes/class-wp-user-avatar-list-table.php
@@ -179 +179 @@
+			 // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			 printf( '<input type="hidden" name="order" value="%s" />', esc_attr( $_REQUEST['order'] ) );
```

### ⚫ XSS — `includes/class-wp-user-avatar-list-table.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar-list-table.php
+++ b/includes/class-wp-user-avatar-list-table.php
@@ -182 +182 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( '<input type="hidden" name="post_mime_type" value="%s" />', esc_attr( $_REQUEST['post_mime_type'] ) );
```

### ⚫ XSS — `includes/class-wp-user-avatar-list-table.php:185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar-list-table.php
+++ b/includes/class-wp-user-avatar-list-table.php
@@ -185 +185 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			printf( '<input type="hidden" name="detached" value="%s" />', esc_attr( $_REQUEST['detached'] ) );
```

---

```
======================================
Round Summary

Target:          one-user-avatar
Version:         2.5.4
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 5
Root Cause:      $file = wp_handle_upload( $file, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
