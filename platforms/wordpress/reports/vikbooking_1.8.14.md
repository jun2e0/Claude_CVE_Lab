# Vulnerability Scan Report — `vikbooking` v1.8.14

- Generated: 2026-07-25 16:51:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b62a5eca9a958dbc419b673de7d5f74b8d1551abc82587bd4873ea888f960f2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 14 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1099` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1099 +1099 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:1105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -1105 +1105 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:6807` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -6807 +6807 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:6817` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -6817 +6817 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:6952` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -6952 +6952 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:6962` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -6962 +6962 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:9533` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -9533 +9533 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:9543` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -9543 +9543 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:9796` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -9796 +9796 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
```

### 🟢 PATH_TRAVERSAL — `admin/controller.php:9806` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/controller.php
+++ b/admin/controller.php
@@ -9806 +9806 @@
+// FIX: sanitize_file_name( basename( $pwhere ) ) + base-dir containment check
 @unlink($pwhere);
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

### 🟢 PATH_TRAVERSAL — `site/helpers/lib.vikbooking.php:12471` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $dest/$src)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/site/helpers/lib.vikbooking.php
+++ b/site/helpers/lib.vikbooking.php
@@ -12471 +12471 @@
+// FIX: sanitize_file_name( basename( $result ) ) + base-dir containment check
 $result = JFile::copy($src, $dest);
```

### ⚪ XSS — `admin/helpers/src/dooraccess/provider/utec.php:283` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/helpers/src/dooraccess/provider/utec.php
+++ b/admin/helpers/src/dooraccess/provider/utec.php
@@ -283 +283 @@
+        // FIX: esc_html( $fp )   /* or esc_attr / wp_kses_post depending on context */
         fwrite($fp, date('c') . "\n" . print_r(file_get_contents('php://input'), true) . "\n" . print_r($app->input->request->getArray(), true) . "\n" . print_r($app->input->server->getArray(), true) . "\n\n\n");
```

## Cross-verified false positives

### ⚫ LFI — `libraries/adapter/input/classes/json.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/libraries/adapter/input/classes/json.php
+++ b/libraries/adapter/input/classes/json.php
@@ -49 +49 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			$this->_raw = file_get_contents('php://input');
```

### ⚫ LFI — `admin/helpers/src/dooraccess/provider/nuki.php:308` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/helpers/src/dooraccess/provider/nuki.php
+++ b/admin/helpers/src/dooraccess/provider/nuki.php
@@ -308 +308 @@
+        // FIX: use an allowlist; validate_file($rawPayload) and restrict to a known base dir
         $rawPayload = file_get_contents('php://input');
```

### ⚫ LFI — `admin/helpers/src/dooraccess/provider/utec.php:283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/helpers/src/dooraccess/provider/utec.php
+++ b/admin/helpers/src/dooraccess/provider/utec.php
@@ -283 +283 @@
+        // FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
         fwrite($fp, date('c') . "\n" . print_r(file_get_contents('php://input'), true) . "\n" . print_r($app->input->request->getArray(), true) . "\n" . print_r($app->input->server->getArray(), true) . "\n\n\n");
```

### ⚫ PATH_TRAVERSAL — `admin/helpers/src/dooraccess/provider/utec.php:283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/helpers/src/dooraccess/provider/utec.php
+++ b/admin/helpers/src/dooraccess/provider/utec.php
@@ -283 +283 @@
+        // FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
         fwrite($fp, date('c') . "\n" . print_r(file_get_contents('php://input'), true) . "\n" . print_r($app->input->request->getArray(), true) . "\n" . print_r($app->input->server->getArray(), true) . "\n\n\n");
```

---

```
======================================
Round Summary

Target:          vikbooking
Version:         1.8.14
Finding:         path_traversal via unlink
Status:          likely_true_positive_dataflow
Candidates:      15  FalsePositives(x-verified): 4
Root Cause:      @unlink($pwhere);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
