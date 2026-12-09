# Vulnerability Scan Report — `user-avatar` v1.4.12

- Generated: 2026-12-09 10:45:15Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db8dd62cefb3018c06c05f443b6b23ef3ab0debb087dda0f4e7fae9a2b17d340`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `user-avatar.php:258` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/user-avatar.php
+++ b/user-avatar.php
@@ -258 +258 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$file = wp_handle_upload($_FILES['uploadedfile'], $overrides);
```

### 🟠 XSS — `user-avatar.php:261` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/user-avatar.php
+++ b/user-avatar.php
@@ -261 +261 @@
+			// FIX: esc_html( $file['error'] )   /* or esc_attr / wp_kses_post depending on context */
 			die( $file['error'] );
```

## Cross-verified false positives

### ⚫ XSS — `user-avatar-pic.php:434` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/user-avatar-pic.php
+++ b/user-avatar-pic.php
@@ -434 +434 @@
+		// FIX: esc_html( $_SERVER['QUERY_STRING'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<br />Query String : ' . htmlentities( $_SERVER['QUERY_STRING'], ENT_QUOTES );
```

---

```
======================================
Round Summary

Target:          user-avatar
Version:         1.4.12
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $file = wp_handle_upload($_FILES['uploadedfile'], $overrides);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
