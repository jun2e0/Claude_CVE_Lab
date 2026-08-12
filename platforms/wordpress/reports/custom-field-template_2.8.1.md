# Vulnerability Scan Report — `custom-field-template` v2.8.1

- Generated: 2026-08-12 06:13:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a613cb8c7d25c355dbcab6e0d5c2361b4811c0a52d399f28c3b3ff8dcf85544e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 3 |
| ⚫ likely_false_positive | 6 |

> Knowledge base has 6 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `custom-field-template.php:3209` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -3209 +3209 @@
+// FIX: esc_html( $out )   /* or esc_attr / wp_kses_post depending on context */
 echo $out;
```

### 🟡 RCE — `custom-field-template.php:3522` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-rce-exec`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-rce-exec`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -3522 +3522 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $options['php'] ) + allowlist
 eval(stripcslashes($options['php'][$data['editCode']]));
```

### 🔵 LFI — `custom-field-template.php:1253` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -1253 +1253 @@
+						// FIX: use an allowlist; validate_file($_FILES['cftfile']) and restrict to a known base dir
 						readfile ($_FILES['cftfile']['tmp_name']);
```

### 🔵 FILE_DELETE — `custom-field-template.php:3555` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_attachment, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -3555 +3555 @@
+								// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 								if ( empty($data['mediaRemove']) && $this->can_delete_cft_attachment($value, $id, $title) ) wp_delete_attachment(absint($value));
```

### 🔵 FILE_DELETE — `custom-field-template.php:3562` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_delete_attachment`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_delete_attachment, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -3562 +3562 @@
+									// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 									if ( empty($data['mediaRemove']) && $this->can_delete_cft_attachment($value, $id, $title) ) wp_delete_attachment(absint($value));
```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `custom-field-template.php:3566` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-file-upload`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -3566 +3566 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload_id = media_handle_upload($title, $id);
```

### ⚫ XSS — `custom-field-template.php:3595` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 engines agree input reaches print_r, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -3595 +3595 @@
+		// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 		print_r($_REQUEST);
```

### ⚫ XSS — `custom-field-template.php:4657` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -4657 +4657 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `custom-field-template.php:4660` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -4660 +4660 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `custom-field-template.php:4663` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -4663 +4663 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `custom-field-template.php:4666` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/custom-field-template.php
+++ b/custom-field-template.php
@@ -4666 +4666 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          custom-field-template
Version:         2.8.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 6
Root Cause:      echo $out;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
