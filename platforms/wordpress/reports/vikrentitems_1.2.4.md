# Vulnerability Scan Report — `vikrentitems` v1.2.4

- Generated: 2026-09-16 01:50:59Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2234637a6af4ce6df037f013af63d9cc09a7834a876b568970955b642b374c80`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🧭 sweep_review | 2 |
| 🟢 likely_true_positive_dataflow | 37 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `admin/controller.php:490` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -490 +490 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:490` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -490 +490 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:498` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -498 +498 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:498` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -498 +498 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:550` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -550 +550 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:550` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -550 +550 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:558` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -558 +558 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:558` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -558 +558 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:735` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -735 +735 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:735` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -735 +735 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:743` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -743 +743 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:743` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -743 +743 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:872` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -872 +872 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:872` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -872 +872 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:880` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -880 +880 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:880` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -880 +880 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1083` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1083 +1083 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:1083` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1083 +1083 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1091` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1091 +1091 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:1091` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1091 +1091 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1250` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1250 +1250 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:1250` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1250 +1250 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1258` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1258 +1258 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:1258` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1258 +1258 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1523` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1523 +1523 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:1523` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1523 +1523 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1531` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1531 +1531 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:1531` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1531 +1531 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1760` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1760 +1760 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:1760` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1760 +1760 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1768` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1768 +1768 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 FILE_DELETE — `admin/controller.php:1768` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1768 +1768 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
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

### 🟢 PATH_TRAVERSAL — `libraries/adapter/filesystem/file.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dest/$src)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/libraries/adapter/filesystem/file.php
+++ b/libraries/adapter/filesystem/file.php
@@ -114 +114 @@
+// FIX: sanitize_file_name( basename( $src ) ) + base-dir containment check
 return @copy(JPath::clean($src), JPath::clean($dest));
```

### 🟢 PATH_TRAVERSAL — `libraries/adapter/filesystem/folder.php:324` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dest/$src)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/libraries/adapter/filesystem/folder.php
+++ b/libraries/adapter/filesystem/folder.php
@@ -324 +324 @@
+// FIX: sanitize_file_name( basename( $ret ) ) + base-dir containment check
 $ret = self::copy($sfid, $dfid, null, $force);
```

### 🟢 PATH_TRAVERSAL — `libraries/adapter/filesystem/folder.php:334` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dest/$src)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/libraries/adapter/filesystem/folder.php
+++ b/libraries/adapter/filesystem/folder.php
@@ -334 +334 @@
+// FIX: sanitize_file_name( basename( $sfid ) ) + base-dir containment check
 if (!JFile::copy($sfid, $dfid))
```

### 🟢 PATH_TRAVERSAL — `site/helpers/lib.vikrentitems.php:8223` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dest/$src)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/site/helpers/lib.vikrentitems.php
+++ b/site/helpers/lib.vikrentitems.php
@@ -8223 +8223 @@
+// FIX: sanitize_file_name( basename( $result ) ) + base-dir containment check
 $result = JFile::copy($src, $dest);
```

### 🔶 BROKEN_ACCESS_CONTROL — `vikrentitems.php:353` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler handle_vikrentitems_endpoint is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=admin_post_nopriv_vikrentitems,admin_post_vikrentitems and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `vikrentitems.php:353` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `admin_post_vikrentitems -> handle_vikrentitems_endpoint`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point admin_post_vikrentitems reaches handle_vikrentitems_endpoint() with NO authorization guard, and that path touches getResponse() -> process() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `vikrentitems.php:353` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `admin_post_nopriv_vikrentitems -> handle_vikrentitems_endpoint`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. engine8 sweep: entry point admin_post_nopriv_vikrentitems reaches handle_vikrentitems_endpoint() with NO authorization guard, and that path touches getResponse() -> process() -> backup/SQL/config file. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `libraries/adapter/input/classes/json.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [interprocedural (param $path)]: taint reaches file_get_contents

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

Target:          vikrentitems
Version:         1.2.4
Finding:         path_traversal via unlink
Status:          likely_true_positive_dataflow
Candidates:      40  FalsePositives(x-verified): 2
Root Cause:      @unlink($pwhere);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
