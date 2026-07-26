# Vulnerability Scan Report — `acymailing` v10.11.1

- Generated: 2026-07-26 10:07:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8caaaf6e64ba6bb09c0871a4b569a654c0e0f2d9bac67062d23dd3f64d6ae43d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `back/Core/wordpress/router.php:17` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $script)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/back/Core/wordpress/router.php
+++ b/back/Core/wordpress/router.php
@@ -17 +17 @@
+// FIX: esc_html( $script )   /* or esc_attr / wp_kses_post depending on context */
 echo '<script type="text/javascript">'.$script.'</script>';
```

### 🟢 OPEN_REDIRECT — `back/Core/wordpress/router.php:76` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $url)]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/back/Core/wordpress/router.php
+++ b/back/Core/wordpress/router.php
@@ -76 +76 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect($url);
```

### 🟢 PATH_TRAVERSAL — `back/helpers/global/file.php:555` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/back/helpers/global/file.php
+++ b/back/helpers/global/file.php
@@ -555 +555 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 if (!@unlink($file)) {
```

### 🟢 FILE_UPLOAD — `back/helpers/global/file.php:607` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $dest/$src)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/back/helpers/global/file.php
+++ b/back/helpers/global/file.php
@@ -607 +607 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if (is_writeable($baseDir) && move_uploaded_file($src, $dest)) {
```

### ⚪ XSS — `back/Controllers/Mails/Edition.php:897` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/back/Controllers/Mails/Edition.php
+++ b/back/Controllers/Mails/Edition.php
@@ -897 +897 @@
+        // FIX: esc_html( $return )   /* or esc_attr / wp_kses_post depending on context */
         echo $return;
```

## Cross-verified false positives

### ⚫ LFI — `back/helpers/global/global.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/back/helpers/global/global.php
+++ b/back/helpers/global/global.php
@@ -176 +176 @@
+    // FIX: use an allowlist; validate_file($rawData) and restrict to a known base dir
     $rawData = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          acymailing
Version:         10.11.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo '<script type="text/javascript">'.$script.'</script>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
