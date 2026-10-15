# Vulnerability Scan Report — `drag-and-drop-multiple-file-upload-contact-form-7` v1.4.0

- Generated: 2026-10-15 22:59:20Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1cb81601f5369eff3dbf88e27e3dd55db36d2771b7e5e44030b098bdd311cc8c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 2 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 6 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/dnd-upload-cf7.php:208` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -208 +208 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		print_r( $_POST );
```

### 🟠 FILE_UPLOAD — `inc/dnd-upload-cf7.php:1201` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -1201 +1201 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( false === move_uploaded_file( $tmp_file, $new_file ) ) {
```

### 🔵 HEADER_INJECTION — `inc/dnd-upload-cf7.php:1294` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 engines agree input reaches header, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -1294 +1294 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['HTTP_USER_AGENT'] )
 		if ( isset( $_SERVER['HTTP_USER_AGENT'] ) && strpos( $_SERVER['HTTP_USER_AGENT'], 'curl' ) !== false ) { // [fixed] guard against missing UA header (PHP 8 undefined-key warning)
```

### ⚪ FILE_DELETE — `inc/dnd-upload-cf7.php:472` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `rmdir`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -472 +472 @@
+						// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 						@rmdir( $dir . $file );
```

### ⚪ FILE_DELETE — `inc/dnd-upload-cf7.php:486` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -486 +486 @@
+				// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 				wp_delete_file( $dir . $file );
```

### ⚪ XSS — `inc/dnd-upload-cf7.php:697` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -697 +697 @@
+		// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 		$file = fopen( $uploads_dir['upload_dir']."/logs.txt", "a") or die("Unable to open file!");
```

### ⚪ LFI — `inc/dnd-upload-cf7.php:697` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -697 +697 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		$file = fopen( $uploads_dir['upload_dir']."/logs.txt", "a") or die("Unable to open file!");
```

### ⚪ XSS — `inc/dnd-upload-cf7.php:698` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -698 +698 @@
+		// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 		fwrite( $file, "\n". ( is_array( $message ) ? print_r( $message, true ) : $message ) );
```

### ⚪ PATH_TRAVERSAL — `inc/dnd-upload-cf7.php:698` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -698 +698 @@
+		// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 		fwrite( $file, "\n". ( is_array( $message ) ? print_r( $message, true ) : $message ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/dnd-upload-cf7.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:dnd_codedropz_upload`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler dnd_upload_cf7_upload() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['dnd-cf7-security-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/dnd-upload-cf7.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dnd_codedropz_upload`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dnd_upload_cf7_upload() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          drag-and-drop-multiple-file-upload-contact-form-7
Version:         1.4.0
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      print_r( $_POST );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
