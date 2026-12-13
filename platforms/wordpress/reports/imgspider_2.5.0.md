# Vulnerability Scan Report — `imgspider` v2.5.0

- Generated: 2026-12-13 10:19:43Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a2af237eff15e1e4964b014b33852083024042fd552fa50eca963fc9cf1b73ca`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 8 |

## Findings (candidates / confirmed)

### 🟠 LFI — `classes/post.class.php:361` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $file/$mime_type)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/post.class.php
+++ b/classes/post.class.php
@@ -361 +361 @@
+        // FIX: use an allowlist; validate_file($head) and restrict to a known base dir
         $head = (string) file_get_contents($file, false, null, 0, 4096);
```

### 🟠 PATH_TRAVERSAL — `classes/post.class.php:408` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file/$filename/$mime_type)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/post.class.php
+++ b/classes/post.class.php
@@ -408 +408 @@
+            // FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
             @unlink($file);
```

### 🟠 FILE_DELETE — `classes/post.class.php:408` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: FILE_DELETE candidate via dataflow [interprocedural (param $file/$filename/$mime_type)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/post.class.php
+++ b/classes/post.class.php
@@ -408 +408 @@
+            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
             @unlink($file);
```

### 🟢 SSRF — `classes/down.class.php:37` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $args)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/classes/down.class.php
+++ b/classes/down.class.php
@@ -37 +37 @@
+// FIX: wp_http_validate_url( $http ) + host allowlist before the request
 $http = wp_remote_get ( $url, $http_options );
```

### 🟢 FILE_UPLOAD — `classes/post.class.php:433` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $image_data/$image_url)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/classes/post.class.php
+++ b/classes/post.class.php
@@ -433 +433 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $move_new_file = @move_uploaded_file($image_data, $new_file);
```

### 🟢 PATH_TRAVERSAL — `classes/post.class.php:439` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $image_data/$image_url)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/classes/post.class.php
+++ b/classes/post.class.php
@@ -439 +439 @@
+// FIX: sanitize_file_name( basename( $new_file ) ) + base-dir containment check
 if (!file_put_contents($new_file, $image_data)) {
```

### 🟢 PATH_TRAVERSAL — `classes/post.class.php:466` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $image_data/$image_url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/post.class.php
+++ b/classes/post.class.php
@@ -466 +466 @@
+// FIX: sanitize_file_name( basename( $new_file ) ) + base-dir containment check
 @unlink($new_file);
```

### 🟢 FILE_DELETE — `classes/post.class.php:466` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $image_data/$image_url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/post.class.php
+++ b/classes/post.class.php
@@ -466 +466 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($new_file);
```

### 🟢 PATH_TRAVERSAL — `classes/post.class.php:472` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $image_data/$image_url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/post.class.php
+++ b/classes/post.class.php
@@ -472 +472 @@
+// FIX: sanitize_file_name( basename( $new_file ) ) + base-dir containment check
 @unlink($new_file);
```

### 🟢 FILE_DELETE — `classes/post.class.php:472` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $image_data/$image_url)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/classes/post.class.php
+++ b/classes/post.class.php
@@ -472 +472 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($new_file);
```

### 🟢 FILE_UPLOAD — `classes/post.class.php:495` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_insert_attachment`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $image_data/$image_url)]: taint reaches wp_insert_attachment

**Suggested fix (diff):**

```diff
--- a/classes/post.class.php
+++ b/classes/post.class.php
@@ -495 +495 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $id = wp_insert_attachment($attachment, $new_file, $post_id);
```

### 🔶 SQL_INJECTION — `classes/ajax.class.php:190` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $job reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          imgspider
Version:         2.5.0
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      $head = (string) file_get_contents($file, false, null, 0, 4096);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
