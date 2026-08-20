# Vulnerability Scan Report — `cf7-views` v3.2.4

- Generated: 2026-08-20 12:47:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10bd87d7e8b5e60a5e660e075423f943f2069f98c544a7e2eab84016d4734a00`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/admin/entries/class-cf7-views-entries-list-table.php:353` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/entries/class-cf7-views-entries-list-table.php
+++ b/inc/admin/entries/class-cf7-views-entries-list-table.php
@@ -353 +353 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo admin_url( 'edit.php?post_type=cf7-views&page=' . $_REQUEST['page'] ); ?>" class="cf7-views-button-secondary">
```

### 🟢 XSS — `inc/admin/class-cf7-views-editor.php:61` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-cf7-views-editor.php
+++ b/inc/admin/class-cf7-views-editor.php
@@ -61 +61 @@
+// FIX: esc_html( $cf7_view_saved_settings )   /* or esc_attr / wp_kses_post depending on context */
 var _view_saved_settings = '<?php echo addslashes( $cf7_view_saved_settings ); ?>';
```

### 🟢 XSS — `inc/admin/class-cf7-views-metabox.php:52` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-cf7-views-metabox.php
+++ b/inc/admin/class-cf7-views-metabox.php
@@ -52 +52 @@
+// FIX: esc_html( $view_saved_settings )   /* or esc_attr / wp_kses_post depending on context */
 var _view_saved_settings = '<?php echo addslashes( $view_saved_settings ); ?>';
```

## Cross-verified false positives

### ⚫ XSS — `inc/admin/class-cf7-views-ajax.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-cf7-views-ajax.php
+++ b/inc/admin/class-cf7-views-ajax.php
@@ -16 +16 @@
+			// FIX: esc_html( $_POST['form_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo cf7_views_get_form_fields( sanitize_text_field( wp_unslash( $_POST['form_id'] ) ) );
```

### ⚫ XSS — `inc/admin/entries/class-cf7-views-entries-admin.php:305` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/entries/class-cf7-views-entries-admin.php
+++ b/inc/admin/entries/class-cf7-views-entries-admin.php
@@ -305 +305 @@
+				// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>">
```

### ⚫ XSS — `inc/admin/entries/class-cf7-views-entries-list-table.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/entries/class-cf7-views-entries-list-table.php
+++ b/inc/admin/entries/class-cf7-views-entries-list-table.php
@@ -336 +336 @@
+			// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>">
```

---

```
======================================
Round Summary

Target:          cf7-views
Version:         3.2.4
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      <a href="<?php echo admin_url( 'edit.php?post_type=cf7-views&page=' . $_REQUEST[
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
