# Vulnerability Scan Report — `one-user-avatar` v2.5.6

- Generated: 2026-10-16 09:29:07Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b2e23610f27da480bcb4cd0509dd1b870063fd824492b39ebc26edad914d5cbb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 8 |

> Knowledge base has 7 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🔵 FILE_DELETE — `includes/class-wp-user-avatar.php:566` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unlink, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar.php
+++ b/includes/class-wp-user-avatar.php
@@ -566 +566 @@
+						// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 						@unlink( $file['file'] );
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

### ⚫ FILE_UPLOAD — `includes/class-wp-user-avatar.php:548` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar.php
+++ b/includes/class-wp-user-avatar.php
@@ -548 +548 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$file = wp_handle_upload( $file, array(
```

### ⚫ PATH_TRAVERSAL — `includes/class-wp-user-avatar.php:566` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches unlink, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar.php
+++ b/includes/class-wp-user-avatar.php
@@ -566 +566 @@
+						// FIX: sanitize_file_name( basename( $file['file'] ) ) + base-dir containment check
 						@unlink( $file['file'] );
```

### ⚫ FILE_UPLOAD — `includes/class-wp-user-avatar.php:620` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_insert_attachment, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-user-avatar.php
+++ b/includes/class-wp-user-avatar.php
@@ -620 +620 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$attachment_id = wp_insert_attachment( $attachment, $file['file'] );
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
Version:         2.5.6
Finding:         file_delete via unlink
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 8
Root Cause:      @unlink( $file['file'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
