# Vulnerability Scan Report — `football-pool` v2.13.5

- Generated: 2026-07-27 13:15:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `033d965b67b26d18a36e4ad09632453ad0076b24b63c9ee0a7d327b41493d9fb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `admin/class-football-pool-admin-games.php:112` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/admin/class-football-pool-admin-games.php
+++ b/admin/class-football-pool-admin-games.php
@@ -112 +112 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				if ( move_uploaded_file( $_FILES['csv_file']['tmp_name'], $new_file ) === false ) {
```

### 🔵 XSS — `admin/class-football-pool-admin-score-calculation.php:898` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 engines agree input reaches printf, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-football-pool-admin-score-calculation.php
+++ b/admin/class-football-pool-admin-score-calculation.php
@@ -898 +898 @@
+					// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 					printf( '<script>location.href = "%s";</script>', $url );
```

### ⚪ XSS — `admin/class-football-pool-admin.php:907` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/class-football-pool-admin.php
+++ b/admin/class-football-pool-admin.php
@@ -907 +907 @@
+		// FIX: esc_html( $current_url )   /* or esc_attr / wp_kses_post depending on context */
 		printf( '<form action="%s" method="post">', $current_url );
```

### ⚪ PATH_TRAVERSAL — `classes/class-football-pool-utils.php:1049` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-football-pool-utils.php
+++ b/classes/class-football-pool-utils.php
@@ -1049 +1049 @@
+						// FIX: sanitize_file_name( basename( $pre ) ) + base-dir containment check
 						file_put_contents( FOOTBALLPOOL_ERROR_LOG, "{$pre}errorlog created{$post}" );
```

### ⚪ XSS — `classes/class-football-pool-utils.php:1061` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class-football-pool-utils.php
+++ b/classes/class-football-pool-utils.php
@@ -1061 +1061 @@
+				// FIX: esc_html( $post )   /* or esc_attr / wp_kses_post depending on context */
 				echo $post;
```

---

```
======================================
Round Summary

Target:          football-pool
Version:         2.13.5
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      if ( move_uploaded_file( $_FILES['csv_file']['tmp_name'], $new_file ) === false 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
