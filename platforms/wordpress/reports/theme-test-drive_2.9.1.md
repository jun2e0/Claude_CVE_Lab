# Vulnerability Scan Report — `theme-test-drive` v2.9.1

- Generated: 2026-08-06 06:50:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e1571e07aae643a78fdaa7172622111ea7712143bb088b833a0c267aef6f0c1e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `themedrive.php:349` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -349 +349 @@
+// FIX: esc_html( $msg_status )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="message" class="updated fade"><p>' . $msg_status . '</p></div>';
```

### 🟢 RCE — `themedrive.php:50` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $file)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -50 +50 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 $result = $unzipArchive->extract(PCLZIP_OPT_PATH, $dir);
```

### 🟢 XSS — `themedrive.php:52` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $file)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -52 +52 @@
+// FIX: esc_html( $unzipArchive )   /* or esc_attr / wp_kses_post depending on context */
 echo 'Could not unarchive the file: ' . $unzipArchive->errorInfo(true) . ' <br />';
```

### 🟢 XSS — `themedrive.php:66` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $package)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -66 +66 @@
+// FIX: esc_html( $package )   /* or esc_attr / wp_kses_post depending on context */
 echo "Downloading the theme from " . $package . "<br>";
```

### 🟢 FILE_UPLOAD — `themedrive.php:67` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $package)]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -67 +67 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $file = download_url($package);
```

### 🟢 XSS — `themedrive.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $package)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -70 +70 @@
+// FIX: esc_html( $file )   /* or esc_attr / wp_kses_post depending on context */
 echo 'Download failed: ' . $file->get_error_message();
```

### 🟢 PATH_TRAVERSAL — `themedrive.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $package)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -81 +81 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 unlink($file);
```

### 🟢 FILE_DELETE — `themedrive.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [interprocedural (param $package)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -81 +81 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink($file);
```

### 🟢 XSS — `themedrive.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $package)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -86 +86 @@
+// FIX: esc_html( $package )   /* or esc_attr / wp_kses_post depending on context */
 echo "<br>Error installing the theme.<br><br>You can try installing the theme manually: <a href=\"$package\">$package</a><br><br>";
```

### 🟢 XSS — `themedrive.php:358` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -358 +358 @@
+// FIX: esc_html( $msg_status )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="message" class="updated fade"><p>' . $msg_status . '</p></div>';
```

### 🔵 OPTIONS_WRITE — `themedrive.php:340` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/themedrive.php
+++ b/themedrive.php
@@ -340 +340 @@
+          // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
           update_option('td_themes', $themedrive);
```

---

```
======================================
Round Summary

Target:          theme-test-drive
Version:         2.9.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      echo '<div id="message" class="updated fade"><p>' . $msg_status . '</p></div>';
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
