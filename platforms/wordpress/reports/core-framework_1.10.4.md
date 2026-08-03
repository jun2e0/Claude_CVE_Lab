# Vulnerability Scan Report — `core-framework` v1.10.4

- Generated: 2026-08-03 06:47:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17509a67413697efaea670d93093db4bab42287ee4c21b652c72ee72795c575a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 7 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:877` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -877 +877 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		\update_option( 'core_framework_selected_preset_backup', $cssString, false );
```

### 🟠 OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:978` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -978 +978 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$response = update_option( 'core_framework_grouped_classes', $grouped_classes, false );
```

### 🟠 OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:1016` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -1016 +1016 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'core_framework_colors', $colors, false );
```

### 🟠 OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:1134` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -1134 +1134 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'core_framework_' . $type . '_license_key', $license_key, false );
```

### 🟠 OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:1210` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -1210 +1210 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$success = update_option( 'core_framework_editor_prefixed_css', $cssString, false );
```

### 🟠 OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:1238` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -1238 +1238 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$success = update_option( 'core_framework_oxygen_css_helper', $cssString, false );
```

### 🟠 OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:1380` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -1380 +1380 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		\update_option( 'core_framework_api_key', $key, false );
```

### 🟢 OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:855` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -855 +855 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 \update_option( $option_name, $settings, false );
```

### ⚪ OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:1595` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -1595 +1595 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'core_framework_colors', $colors, false );
```

### ⚪ OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:1742` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -1742 +1742 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			$response = update_option( 'core_framework_grouped_classes', $grouped_classes, false );
```

### ⚪ OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:1799` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -1799 +1799 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$success = update_option( 'core_framework_editor_prefixed_css', $cssString, false );
```

### ⚪ OPTIONS_WRITE — `wp/App/Rest/AllPoints.php:1849` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -1849 +1849 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		$success = update_option( 'core_framework_oxygen_css_helper', $cssString, false );
```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `wp/App/Rest/AllPoints.php:867` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -867 +867 @@
+			// FIX: sanitize_file_name( basename( $bytes_saved ) ) + base-dir containment check
 			$bytes_saved = \file_put_contents( $plugin_root . 'assets/public/css/core_framework_' . get_current_blog_id() . '.css', $cssString );
```

### ⚫ PATH_TRAVERSAL — `wp/App/Rest/AllPoints.php:869` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches file_put_contents with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/App/Rest/AllPoints.php
+++ b/wp/App/Rest/AllPoints.php
@@ -869 +869 @@
+			// FIX: sanitize_file_name( basename( $bytes_saved ) ) + base-dir containment check
 			$bytes_saved = \file_put_contents( $plugin_root . 'assets/public/css/core_framework.css', $cssString );
```

### ⚫ PATH_TRAVERSAL — `wp/App/Frontend/Enqueue.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/App/Frontend/Enqueue.php
+++ b/wp/App/Frontend/Enqueue.php
@@ -47 +47 @@
+// FIX: sanitize_file_name( basename( $helper ) ) + base-dir containment check
 file_put_contents( $helper->getStylesheetPath(), get_option( 'core_framework_selected_preset_backup', '' ) );
```

### ⚫ PATH_TRAVERSAL — `wp/App/Frontend/Enqueue.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/App/Frontend/Enqueue.php
+++ b/wp/App/Frontend/Enqueue.php
@@ -53 +53 @@
+// FIX: sanitize_file_name( basename( $input ) ) + base-dir containment check
 file_put_contents( plugin_dir_path( CORE_FRAMEWORK_ABSOLUTE ) . '/assets/public/css/core_framework.css', get_option( 'core_framework_selected_preset_backup', '' ) );
```

### ⚫ PATH_TRAVERSAL — `wp/Config/Setup.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/Config/Setup.php
+++ b/wp/Config/Setup.php
@@ -130 +130 @@
+// FIX: sanitize_file_name( basename( $helper ) ) + base-dir containment check
 file_put_contents( $helper->getStylesheetPath(), get_option( 'core_framework_selected_preset_backup', '' ) );
```

### ⚫ PATH_TRAVERSAL — `wp/Config/Setup.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/wp/Config/Setup.php
+++ b/wp/Config/Setup.php
@@ -136 +136 @@
+// FIX: sanitize_file_name( basename( $input ) ) + base-dir containment check
 file_put_contents( plugin_dir_path( CORE_FRAMEWORK_ABSOLUTE ) . '/assets/public/css/core_framework.css', get_option( 'core_framework_selected_preset_backup', '' ) );
```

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
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 7
Root Cause:      \update_option( 'core_framework_selected_preset_backup', $cssString, false );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
