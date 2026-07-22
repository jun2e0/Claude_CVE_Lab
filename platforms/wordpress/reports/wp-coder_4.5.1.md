# Vulnerability Scan Report — `wp-coder` v4.5.1

- Generated: 2026-07-22 09:01:17Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b81e7bc1d1dab5b32ec780278c11aa1360fe0a4d30778abbfd733f452410af33`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `classes/Dashboard/ImporterExporter.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/Dashboard/ImporterExporter.php
+++ b/classes/Dashboard/ImporterExporter.php
@@ -84 +84 @@
+		// FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
 		$settings    = json_decode( file_get_contents( $import_file ), false );
```

### 🟢 DESERIALIZE — `classes/Dashboard/FolderManager.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data/$id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/Dashboard/FolderManager.php
+++ b/classes/Dashboard/FolderManager.php
@@ -71 +71 @@
+// FIX: json_decode($param) OR unserialize($param, ['allowed_classes' => false])
 $param      = ! empty( $data['param'] ) ? maybe_unserialize( $data['param'] ) : [];
```

### 🟢 PATH_TRAVERSAL — `classes/Dashboard/FolderManager.php:77` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $data/$id)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/classes/Dashboard/FolderManager.php
+++ b/classes/Dashboard/FolderManager.php
@@ -77 +77 @@
+// FIX: sanitize_file_name( basename( $path_style ) ) + base-dir containment check
 return file_put_contents( $path_style, $css );
```

### 🟢 DESERIALIZE — `classes/Dashboard/FolderManager.php:87` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data/$id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/Dashboard/FolderManager.php
+++ b/classes/Dashboard/FolderManager.php
@@ -87 +87 @@
+// FIX: json_decode($param) OR unserialize($param, ['allowed_classes' => false])
 $param = ! empty( $data['param'] ) ? maybe_unserialize( $data['param'] ) : [];
```

### 🟢 PATH_TRAVERSAL — `classes/Dashboard/FolderManager.php:103` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $data/$id)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/classes/Dashboard/FolderManager.php
+++ b/classes/Dashboard/FolderManager.php
@@ -103 +103 @@
+// FIX: sanitize_file_name( basename( $path_js ) ) + base-dir containment check
 return file_put_contents( $path_js, $js_code );
```

### 🟢 PATH_TRAVERSAL — `classes/Dashboard/FolderManager.php:130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $data/$id)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/classes/Dashboard/FolderManager.php
+++ b/classes/Dashboard/FolderManager.php
@@ -130 +130 @@
+// FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
 return file_put_contents( $path, $content );
```

## Cross-verified false positives

### ⚫ XSS — `classes/Dashboard/ListTable.php:29` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Dashboard/ListTable.php
+++ b/classes/Dashboard/ListTable.php
@@ -29 +29 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `classes/Dashboard/ListTable.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/Dashboard/ListTable.php
+++ b/classes/Dashboard/ListTable.php
@@ -32 +32 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/pages/1.list.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pages/1.list.php
+++ b/includes/pages/1.list.php
@@ -37 +37 @@
+            // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>"/>
```

---

```
======================================
Round Summary

Target:          wp-coder
Version:         4.5.1
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 3
Root Cause:      $settings    = json_decode( file_get_contents( $import_file ), false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
