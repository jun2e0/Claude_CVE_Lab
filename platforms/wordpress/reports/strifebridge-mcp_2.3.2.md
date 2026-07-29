# Vulnerability Scan Report — `strifebridge-mcp` v2.3.2

- Generated: 2026-07-29 23:16:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e9bc605c51904f174aaadc872749c9beb275260bb56081f01b2432fdb2afa26a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 8 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `includes/media.php:69` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_upload_bits`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $request)]: taint reaches wp_upload_bits

**Suggested fix (diff):**

```diff
--- a/includes/media.php
+++ b/includes/media.php
@@ -69 +69 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $upload = wp_upload_bits($name, null, $data);
```

### 🟢 PATH_TRAVERSAL — `includes/media.php:84` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $request)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/media.php
+++ b/includes/media.php
@@ -84 +84 @@
+// FIX: sanitize_file_name( basename( $upload['file'] ) ) + base-dir containment check
 @unlink($upload['file']);
```

### 🟢 PATH_TRAVERSAL — `includes/media.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $request)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/media.php
+++ b/includes/media.php
@@ -88 +88 @@
+// FIX: sanitize_file_name( basename( $upload['file'] ) ) + base-dir containment check
 @unlink($upload['file']);
```

### 🟢 LFI — `mcp/mcp.php:269` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $id/$params)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/mcp/mcp.php
+++ b/mcp/mcp.php
@@ -269 +269 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 $include = $input['include'] ?? ['meta', 'terms', 'thumbnail', 'author'];
```

### 🟢 LFI — `mcp/mcp.php:287` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $id/$params)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/mcp/mcp.php
+++ b/mcp/mcp.php
@@ -287 +287 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 if (in_array('meta', (array) $include, true)) {
```

### 🟢 LFI — `mcp/mcp.php:293` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $id/$params)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/mcp/mcp.php
+++ b/mcp/mcp.php
@@ -293 +293 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 if (in_array('terms', (array) $include, true)) {
```

### 🟢 LFI — `mcp/mcp.php:304` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $id/$params)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/mcp/mcp.php
+++ b/mcp/mcp.php
@@ -304 +304 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 if (in_array('thumbnail', (array) $include, true)) {
```

### 🟢 LFI — `mcp/mcp.php:310` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $id/$params)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/mcp/mcp.php
+++ b/mcp/mcp.php
@@ -310 +310 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 if (in_array('author', (array) $include, true)) {
```

## Cross-verified false positives

### ⚫ SQLI — `includes/options.php:171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/options.php
+++ b/includes/options.php
@@ -171 +171 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
         $rows    = $wpdb->get_results($wpdb->prepare("SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE %s ORDER BY option_name LIMIT 100", $pattern), ARRAY_A);
```

---

```
======================================
Round Summary

Target:          strifebridge-mcp
Version:         2.3.2
Finding:         file_upload via wp_upload_bits
Status:          likely_true_positive_dataflow
Candidates:      8  FalsePositives(x-verified): 1
Root Cause:      $upload = wp_upload_bits($name, null, $data);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
