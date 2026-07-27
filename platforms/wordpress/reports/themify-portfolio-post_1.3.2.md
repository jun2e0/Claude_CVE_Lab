# Vulnerability Scan Report — `themify-portfolio-post` v1.3.2

- Generated: 2026-07-27 10:17:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d4944dc41183b1320d2f7d455a5011ab4e4c57198124c941f4d32c0e2ce6a064`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/admin.php:94` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin.php
+++ b/includes/admin.php
@@ -94 +94 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🔵 XSS — `includes/themify-metabox/includes/themify-field-types.php:1294` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-field-types.php
+++ b/includes/themify-metabox/includes/themify-field-types.php
@@ -1294 +1294 @@
+	// FIX: esc_html( $_POST['media_lib_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( ! wp_verify_nonce( $_POST['media_lib_nonce'], 'media_lib_nonce' ) ) die(-1);
```

### 🔵 DESERIALIZE — `includes/themify-metabox/includes/themify-metabox-core.php:572` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-metabox-core.php
+++ b/includes/themify-metabox/includes/themify-metabox-core.php
@@ -572 +572 @@
+					// FIX: json_decode($currentSwatches) OR unserialize($currentSwatches, ['allowed_classes' => false])
 					$currentSwatches = unserialize( get_option( 'themify_saved_' . $type, serialize( array() ) ) );
```

### 🔵 HEADER_INJECTION — `includes/themify-metabox/includes/themify-metabox-core.php:675` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-metabox-core.php
+++ b/includes/themify-metabox/includes/themify-metabox-core.php
@@ -675 +675 @@
+			// FIX: strip CR/LF and sanitize before header( $type )
 			header( 'Content-Disposition: attachment; filename="themify_' . $type . '_export_' . date( 'Y_m_d' ) . '.txt"' );
```

### 🔵 XSS — `includes/themify-metabox/includes/themify-metabox-core.php:679` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-metabox-core.php
+++ b/includes/themify-metabox/includes/themify-metabox-core.php
@@ -679 +679 @@
+			// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 			echo get_option( 'themify_saved_' . $type, serialize( array() ) );
```

### ⚪ DESERIALIZE — `includes/themify-metabox/includes/themify-metabox-core.php:626` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-metabox-core.php
+++ b/includes/themify-metabox/includes/themify-metabox-core.php
@@ -626 +626 @@
+		// FIX: json_decode($colors) OR unserialize($colors, ['allowed_classes' => false])
 		$colors = maybe_unserialize( get_option( 'themify_saved_colors', serialize( $default['colors'] ) ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/themify-metabox/includes/themify-metabox-core.php:33` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:themify_import_colors`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax themify_import_colors() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/themify-metabox/includes/themify-metabox-core.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:themify_save_colors`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax themify_save_colors() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/themify-metabox/includes/themify-field-types.php:1237` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 3 engines agree input reaches wp_handle_upload, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-field-types.php
+++ b/includes/themify-metabox/includes/themify-field-types.php
@@ -1237 +1237 @@
+	// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 	$file = wp_handle_upload($_FILES[$imgid . 'async-upload'], array('test_form' => true, 'action' => 'themify_plupload'));
```

### ⚫ FILE_UPLOAD — `includes/themify-metabox/includes/themify-field-types.php:1260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_insert_attachment, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-field-types.php
+++ b/includes/themify-metabox/includes/themify-field-types.php
@@ -1260 +1260 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$attach_id = wp_insert_attachment( $attachment, $file['file'], $postid );
```

### ⚫ FILE_UPLOAD — `includes/themify-metabox/includes/themify-field-types.php:1262` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches wp_insert_attachment, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-field-types.php
+++ b/includes/themify-metabox/includes/themify-field-types.php
@@ -1262 +1262 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$attach_id = wp_insert_attachment( $attachment, $file['file'] );
```

### ⚫ XSS — `includes/themify-metabox/includes/themify-field-types.php:1241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-field-types.php
+++ b/includes/themify-metabox/includes/themify-field-types.php
@@ -1241 +1241 @@
+		// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode($file);
```

### ⚫ XSS — `includes/themify-metabox/includes/themify-field-types.php:1286` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-field-types.php
+++ b/includes/themify-metabox/includes/themify-field-types.php
@@ -1286 +1286 @@
+	// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $file );
```

### ⚫ XSS — `includes/themify-metabox/includes/themify-field-types.php:1312` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-field-types.php
+++ b/includes/themify-metabox/includes/themify-field-types.php
@@ -1312 +1312 @@
+	// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode($file);
```

### ⚫ DESERIALIZE — `includes/themify-metabox/includes/themify-metabox-core.php:562` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/themify-metabox/includes/themify-metabox-core.php
+++ b/includes/themify-metabox/includes/themify-metabox-core.php
@@ -562 +562 @@
+			// FIX: json_decode($new_data) OR unserialize($new_data, ['allowed_classes' => false])
 			$new_data = unserialize( $fileContent , ['allowed_classes' => false] );
```

---

```
======================================
Round Summary

Target:          themify-portfolio-post
Version:         1.3.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 7
Root Cause:      echo $html;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
