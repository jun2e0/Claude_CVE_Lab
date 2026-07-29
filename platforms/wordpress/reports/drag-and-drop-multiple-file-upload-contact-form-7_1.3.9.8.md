# Vulnerability Scan Report — `drag-and-drop-multiple-file-upload-contact-form-7` v1.3.9.8

- Generated: 2026-07-29 03:13:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9065ddb44b856920020a032270f4d71fcec1bd282ea2a8e7a57425e06199acc2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/dnd-upload-cf7.php:75` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -75 +75 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		print_r( $_POST );
```

### 🟠 FILE_UPLOAD — `inc/dnd-upload-cf7.php:1012` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -1012 +1012 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( false === move_uploaded_file( $tmp_file, $new_file ) ) {
```

### ⚪ XSS — `inc/dnd-upload-cf7.php:540` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -540 +540 @@
+		// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 		$file = fopen( $uploads_dir['upload_dir']."/logs.txt", "a") or die("Unable to open file!");
```

### ⚪ LFI — `inc/dnd-upload-cf7.php:540` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -540 +540 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		$file = fopen( $uploads_dir['upload_dir']."/logs.txt", "a") or die("Unable to open file!");
```

### ⚪ XSS — `inc/dnd-upload-cf7.php:541` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -541 +541 @@
+		// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 		fwrite( $file, "\n". ( is_array( $message ) ? print_r( $message, true ) : $message ) );
```

### ⚪ PATH_TRAVERSAL — `inc/dnd-upload-cf7.php:541` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/dnd-upload-cf7.php
+++ b/inc/dnd-upload-cf7.php
@@ -541 +541 @@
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
Version:         1.3.9.8
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      print_r( $_POST );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
