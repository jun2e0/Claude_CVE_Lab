# Vulnerability Scan Report — `multiple-pages-generator-by-porthas` v4.1.8

- Generated: 2026-07-25 03:00:43Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `8a2c5308d8229c61673aa1bd0534f4a250dbb9aab8bb820bf014cb2bad98eaf6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 22 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 XSS — `controllers/ProjectsListManage.php:338` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/controllers/ProjectsListManage.php
+++ b/controllers/ProjectsListManage.php
@@ -338 +338 @@
+// FIX: esc_html( $destination )   /* or esc_attr / wp_kses_post depending on context */
 do_action( 'themeisle_log_event', MPG_NAME, sprintf( 'Unable to download file = %s', print_r( $destination, true ) ), 'debug', __FILE__, __LINE__ );
```

### 🟢 LFI — `lib/src/Spout/Common/Helper/GlobalFunctionsHelper.php:23` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $fileName)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/lib/src/Spout/Common/Helper/GlobalFunctionsHelper.php
+++ b/lib/src/Spout/Common/Helper/GlobalFunctionsHelper.php
@@ -23 +23 @@
+// FIX: use an allowlist; validate_file($fileName) and restrict to a known base dir
 return \fopen($fileName, $mode);
```

### 🟢 PATH_TRAVERSAL — `lib/src/Spout/Common/Helper/GlobalFunctionsHelper.php:129` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $handle)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/lib/src/Spout/Common/Helper/GlobalFunctionsHelper.php
+++ b/lib/src/Spout/Common/Helper/GlobalFunctionsHelper.php
@@ -129 +129 @@
+// FIX: sanitize_file_name( basename( $handle ) ) + base-dir containment check
 return \fwrite($handle, $string);
```

### 🟢 LFI — `lib/src/Spout/Common/Helper/GlobalFunctionsHelper.php:179` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $filePath)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/src/Spout/Common/Helper/GlobalFunctionsHelper.php
+++ b/lib/src/Spout/Common/Helper/GlobalFunctionsHelper.php
@@ -179 +179 @@
+// FIX: use an allowlist; validate_file($realFilePath) and restrict to a known base dir
 return \file_get_contents($realFilePath);
```

### 🟢 LFI — `models/DatasetModel.php:141` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $project_id)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -141 +141 @@
+// FIX: use an allowlist; validate_file($manifest_contents) and restrict to a known base dir
 $manifest_contents = file_get_contents( $manifest_path );
```

### 🟢 LFI — `models/DatasetModel.php:199` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $lock_token/$project_id)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -199 +199 @@
+// FIX: use an allowlist; validate_file($permalinks_file) and restrict to a known base dir
 $permalinks_file      = fopen( $permalinks_temp_path, 'w' );
```

### 🟢 PATH_TRAVERSAL — `models/DatasetModel.php:204` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $lock_token/$project_id)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -204 +204 @@
+// FIX: sanitize_file_name( basename( $permalinks_file ) ) + base-dir containment check
 if ( 1 !== fwrite( $permalinks_file, '{' ) ) {
```

### 🟢 PATH_TRAVERSAL — `models/DatasetModel.php:257` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $lock_token/$project_id)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -257 +257 @@
+// FIX: sanitize_file_name( basename( $permalinks_file ) ) + base-dir containment check
 if ( 1 !== fwrite( $permalinks_file, '}' ) ) {
```

### 🟢 LFI — `models/DatasetModel.php:263` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $lock_token/$project_id)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -263 +263 @@
+// FIX: use an allowlist; validate_file($index_file) and restrict to a known base dir
 $index_file = fopen( $index_temp_path, 'w' );
```

### 🟢 LFI — `models/DatasetModel.php:280` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $lock_token/$project_id)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -280 +280 @@
+// FIX: use an allowlist; validate_file($permalinks_contents) and restrict to a known base dir
 $permalinks_contents = @file_get_contents( $permalinks_temp_path );
```

### 🟢 PATH_TRAVERSAL — `models/DatasetModel.php:329` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $lock_token/$project_id)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -329 +329 @@
+// FIX: sanitize_file_name( basename( $permalinks_temp_path ) ) + base-dir containment check
 unlink( $permalinks_temp_path );
```

### 🟢 LFI — `models/DatasetModel.php:406` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $project_id)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -406 +406 @@
+// FIX: use an allowlist; validate_file($index_content) and restrict to a known base dir
 $index_content = file_get_contents( $index_path );
```

### 🟢 PATH_TRAVERSAL — `models/DatasetModel.php:623` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $project_id)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -623 +623 @@
+// FIX: sanitize_file_name( basename( $success ) ) + base-dir containment check
 $success = file_put_contents( $chunk_path, json_encode( $current_chunk_data, MPG_JSON_OPTIONS ) );
```

### 🟢 LFI — `models/DatasetModel.php:670` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $build_id/$chunk_number/$project_id)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -670 +670 @@
+// FIX: use an allowlist; validate_file($chunk_content) and restrict to a known base dir
 $chunk_content = file_get_contents( $chunk_path );
```

### 🟢 LFI — `models/DatasetModel.php:740` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $build_id/$project_id)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -740 +740 @@
+// FIX: use an allowlist; validate_file($index_content) and restrict to a known base dir
 $index_content = file_get_contents( $index_path );
```

### 🟢 SQLI — `models/DatasetModel.php:1001` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $project)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -1001 +1001 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $dataset_path )   /* never interpolate raw */
 $dataset_path = $wpdb->get_var(
```

### 🟢 PATH_TRAVERSAL — `models/DatasetModel.php:1203` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file_handle/$index_file_path/$temp_file_path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -1203 +1203 @@
+// FIX: sanitize_file_name( basename( $temp_file_path ) ) + base-dir containment check
 unlink( $temp_file_path );
```

### 🟢 PATH_TRAVERSAL — `models/DatasetModel.php:1219` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -1219 +1219 @@
+// FIX: sanitize_file_name( basename( $written_bytes ) ) + base-dir containment check
 $written_bytes  = fwrite( $file, $content );
```

### 🟢 PATH_TRAVERSAL — `models/DatasetModel.php:1278` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $destination_path/$source_path)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -1278 +1278 @@
+// FIX: sanitize_file_name( basename( $source_path ) ) + base-dir containment check
 return rename( $source_path, $destination_path );
```

### 🟢 LFI — `models/DatasetModel.php:1378` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $project_id)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -1378 +1378 @@
+// FIX: use an allowlist; validate_file($old_manifest) and restrict to a known base dir
 $old_manifest = json_decode( (string) file_get_contents( $manifest_path ), true );
```

### 🟢 LFI — `models/DatasetModel.php:1385` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $project_id)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -1385 +1385 @@
+// FIX: use an allowlist; validate_file($manifest_file) and restrict to a known base dir
 $manifest_file = fopen( $temp_path, 'w' );
```

### 🟢 PATH_TRAVERSAL — `models/DatasetModel.php:1409` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $project_id)]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/models/DatasetModel.php
+++ b/models/DatasetModel.php
@@ -1409 +1409 @@
+// FIX: sanitize_file_name( basename( $published ) ) + base-dir containment check
 $published = rename( $temp_path, $manifest_path );
```

### ⚪ SQLI — `controllers/SpintaxController.php:66` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/controllers/SpintaxController.php
+++ b/controllers/SpintaxController.php
@@ -66 +66 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $spintax_string )   /* never interpolate raw */
             $spintax_string = $wpdb->get_results('SELECT `spintax_string`, `id` FROM ' . $table_name . ' WHERE `url` = "' . $requested_url . '" and `block_id` = "' . $block_id . '"');
```

## Cross-verified false positives

### ⚫ XSS — `views/project-builder/main/index.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/project-builder/main/index.php
+++ b/views/project-builder/main/index.php
@@ -156 +156 @@
+                                                    // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                                     <code><?php echo esc_url( MPG_Helper::get_webhook_url( sanitize_text_field( $_GET['id'] ?? '' ) ) ) ?></code>
```

### ⚫ XSS — `views/project-builder/main/index.php:613` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/project-builder/main/index.php
+++ b/views/project-builder/main/index.php
@@ -613 +613 @@
+                        // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <button class="save-changes button btn btn-primary disabled"><?php echo isset( $_GET['id'] ) ? esc_html__( 'Save changes', 'multiple-pages-generator-by-porthas' ) : esc_html__( 'Publish', 'multiple-pages-generator-by-porthas' ); ?></button>
```

### ⚫ XSS — `views/projects-list/projects.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/projects-list/projects.php
+++ b/views/projects-list/projects.php
@@ -35 +35 @@
+			// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="search" id="search_email-search-input" name="s" value="<?php echo isset( $_GET['s'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET['s'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification ?>" placeholder="<?php esc_attr_e( 'Search by project name', 'multiple-pages-generator-by-porthas' ); ?>">
```

---

```
======================================
Round Summary

Target:          multiple-pages-generator-by-porthas
Version:         4.1.8
Finding:         xss via print_r
Status:          likely_true_positive_dataflow
Candidates:      23  FalsePositives(x-verified): 3
Root Cause:      do_action( 'themeisle_log_event', MPG_NAME, sprintf( 'Unable to download file = 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
