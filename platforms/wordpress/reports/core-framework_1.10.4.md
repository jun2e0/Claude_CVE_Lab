# Vulnerability Scan Report — `core-framework` v1.10.4

- Generated: 2026-07-26 15:03:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17509a67413697efaea670d93093db4bab42287ee4c21b652c72ee72795c575a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 PATH_TRAVERSAL — `wp/App/Rest/AllPoints.php:867` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -867 +867 @@
+			// FIX: sanitize_file_name( basename( $bytes_saved ) ) + base-dir containment check
 			$bytes_saved = \file_put_contents( $plugin_root . 'assets/public/css/core_framework_' . get_current_blog_id() . '.css', $cssString );
```

### 🟠 PATH_TRAVERSAL — `wp/App/Rest/AllPoints.php:869` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -869 +869 @@
+			// FIX: sanitize_file_name( basename( $bytes_saved ) ) + base-dir containment check
 			$bytes_saved = \file_put_contents( $plugin_root . 'assets/public/css/core_framework.css', $cssString );
```

### 🟢 PATH_TRAVERSAL — `wp/App/Frontend/Enqueue.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/App/Frontend/Enqueue.php
+++ b/wp/App/Frontend/Enqueue.php
@@ -47 +47 @@
+// FIX: sanitize_file_name( basename( $helper ) ) + base-dir containment check
 file_put_contents( $helper->getStylesheetPath(), get_option( 'core_framework_selected_preset_backup', '' ) );
```

### 🟢 PATH_TRAVERSAL — `wp/App/Frontend/Enqueue.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/App/Frontend/Enqueue.php
+++ b/wp/App/Frontend/Enqueue.php
@@ -53 +53 @@
+// FIX: sanitize_file_name( basename( $input ) ) + base-dir containment check
 file_put_contents( plugin_dir_path( CORE_FRAMEWORK_ABSOLUTE ) . '/assets/public/css/core_framework.css', get_option( 'core_framework_selected_preset_backup', '' ) );
```

### 🟢 PATH_TRAVERSAL — `wp/App/Rest/AllPoints.php:1562` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -1562 +1562 @@
+// FIX: sanitize_file_name( basename( $bytes_saved ) ) + base-dir containment check
 $bytes_saved = \file_put_contents( $plugin_root . 'assets/public/css/core_framework_' . get_current_blog_id() . '.css', $css );
```

### 🟢 PATH_TRAVERSAL — `wp/Config/Setup.php:130` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/Config/Setup.php
+++ b/wp/Config/Setup.php
@@ -130 +130 @@
+// FIX: sanitize_file_name( basename( $helper ) ) + base-dir containment check
 file_put_contents( $helper->getStylesheetPath(), get_option( 'core_framework_selected_preset_backup', '' ) );
```

### 🟢 PATH_TRAVERSAL — `wp/Config/Setup.php:136` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/Config/Setup.php
+++ b/wp/Config/Setup.php
@@ -136 +136 @@
+// FIX: sanitize_file_name( basename( $input ) ) + base-dir containment check
 file_put_contents( plugin_dir_path( CORE_FRAMEWORK_ABSOLUTE ) . '/assets/public/css/core_framework.css', get_option( 'core_framework_selected_preset_backup', '' ) );
```

## Cross-verified false positives

### ⚫ SQLI — `wp/App/Rest/AllPoints.php:605` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -605 +605 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $exists )   /* never interpolate raw */
 		$exists = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM $table_name WHERE id = %s", $id ) );
```

---

```
======================================
Round Summary

Target:          core-framework
Version:         1.10.4
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      $bytes_saved = \file_put_contents( $plugin_root . 'assets/public/css/core_framew
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
