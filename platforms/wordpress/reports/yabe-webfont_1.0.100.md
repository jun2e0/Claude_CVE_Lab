# Vulnerability Scan Report — `yabe-webfont` v1.0.100

- Generated: 2026-07-26 23:56:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0ddee116fb6253c9f13d95a7e4245366b36ccaefb0ddcbf4f54037a99bec748e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### 🟢 SSRF — `src/Api/Setting/AdobeFonts.php:39` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/src/Api/Setting/AdobeFonts.php
+++ b/src/Api/Setting/AdobeFonts.php
@@ -39 +39 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = \wp_remote_get(\sprintf('https://typekit.com/api/v1/json/kits/%s/published', $project_id));
```

### 🟢 FILE_UPLOAD — `src/Utils/Upload.php:68` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file_url)]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/src/Utils/Upload.php
+++ b/src/Utils/Upload.php
@@ -68 +68 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $temp_file = \download_url($file_url);
```

### 🟢 FILE_UPLOAD — `src/Utils/Upload.php:75` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_handle_sideload`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file_url)]: taint reaches wp_handle_sideload

**Suggested fix (diff):**

```diff
--- a/src/Utils/Upload.php
+++ b/src/Utils/Upload.php
@@ -75 +75 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $sideload = \wp_handle_sideload($file, ['test_form' => \false, 'test_size' => \false]);
```

### 🟢 FILE_UPLOAD — `src/Utils/Upload.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file_url)]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/src/Utils/Upload.php
+++ b/src/Utils/Upload.php
@@ -81 +81 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $attachment_id = \wp_insert_attachment(['guid' => $sideload['url'], 'post_mime_type' => $sideload['type'], 'post_title' => \basename($sideload['file']), 'post_content' => '', 'post_status' => 'inherit'], $sideload['file']);
```

### 🟢 PATH_TRAVERSAL — `src/Utils/Upload.php:92` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file_url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/src/Utils/Upload.php
+++ b/src/Utils/Upload.php
@@ -92 +92 @@
+// FIX: sanitize_file_name( basename( $temp_file ) ) + base-dir containment check
 \unlink($temp_file);
```

### ⚪ LFI — `src/Api/Font.php:659` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Api/Font.php
+++ b/src/Api/Font.php
@@ -659 +659 @@
+            // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
             $payload = \file_get_contents(\dirname(YABE_WEBFONT::FILE) . '/fonts.json');
```

### ⚪ LFI — `src/Api/Font.php:685` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Api/Font.php
+++ b/src/Api/Font.php
@@ -685 +685 @@
+            // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
             $payload = \file_get_contents(\dirname(YABE_WEBFONT::FILE) . '/fonts.json');
```

---

```
======================================
Round Summary

Target:          yabe-webfont
Version:         1.0.100
Finding:         ssrf via wp_remote
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $response = \wp_remote_get(\sprintf('https://typekit.com/api/v1/json/kits/%s/pub
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
