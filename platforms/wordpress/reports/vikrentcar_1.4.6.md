# Vulnerability Scan Report — `vikrentcar` v1.4.6

- Generated: 2026-07-29 01:27:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4a877784eb94f61bdbd0152bc77f4cfba723f23004dd7a3dd08c980ffb8ca7f6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 14 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `admin/controller.php:728` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -728 +728 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:736` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -736 +736 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:861` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -861 +861 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:869` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -869 +869 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1070` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1070 +1070 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1078` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1078 +1078 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1227` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1227 +1227 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1235` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1235 +1235 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1456` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1456 +1456 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1462` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1462 +1462 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1729` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1729 +1729 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1735` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1735 +1735 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_UPLOAD — `libraries/adapter/filesystem/file.php:66` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $dest/$src)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/libraries/adapter/filesystem/file.php
+++ b/libraries/adapter/filesystem/file.php
@@ -66 +66 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if (is_writeable($baseDir) && move_uploaded_file($src, $dest))
```

### 🟢 PATH_TRAVERSAL — `site/helpers/lib.vikrentcar.php:8351` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dest/$src)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/site/helpers/lib.vikrentcar.php
+++ b/site/helpers/lib.vikrentcar.php
@@ -8351 +8351 @@
+// FIX: sanitize_file_name( basename( $result ) ) + base-dir containment check
 $result = JFile::copy($src, $dest);
```

## Cross-verified false positives

### ⚫ LFI — `libraries/adapter/input/classes/json.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $code/$eclevel)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/libraries/adapter/input/classes/json.php
+++ b/libraries/adapter/input/classes/json.php
@@ -49 +49 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			$this->_raw = file_get_contents('php://input');
```

### ⚫ SSRF — `site/helpers/tcpdf/include/tcpdf_static.php:1825` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_setopt_url`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches curl_setopt_url

**Suggested fix (diff):**

```diff
--- a/site/helpers/tcpdf/include/tcpdf_static.php
+++ b/site/helpers/tcpdf/include/tcpdf_static.php
@@ -1825 +1825 @@
+// FIX: wp_http_validate_url( $crs ) + host allowlist before the request
 curl_setopt($crs, CURLOPT_URL, $url);
```

---

```
======================================
Round Summary

Target:          vikrentcar
Version:         1.4.6
Finding:         path_traversal via unlink
Status:          likely_true_positive_dataflow
Candidates:      14  FalsePositives(x-verified): 2
Root Cause:      @unlink($pwhere);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
