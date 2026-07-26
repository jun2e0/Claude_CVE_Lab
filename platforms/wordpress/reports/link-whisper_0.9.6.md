# Vulnerability Scan Report — `link-whisper` v0.9.6

- Generated: 2026-07-26 04:34:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1531411082c7b346cb4cd23516d604479155cc2c545d43e8685fd6873821692f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 9 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 10 |
| 🟣 authz_review | 10 |
| ⚪ needs_review | 20 |
| ⚫ likely_false_positive | 34 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `core/Wpil/ClickTracker.php:702` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [interprocedural (param $post_type/$range)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/core/Wpil/ClickTracker.php
+++ b/core/Wpil/ClickTracker.php
@@ -702 +702 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $click_data )   /* never interpolate raw */
 $click_data = $wpdb->get_results($query);
```

### 🟠 SQLI — `core/Wpil/Dashboard.php:736` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Dashboard.php
+++ b/core/Wpil/Dashboard.php
@@ -736 +736 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
         $result = $wpdb->get_results("SELECT * FROM {$wpdb->prefix}wpil_report_links WHERE host IS NOT NULL {$host} {$search} {$ignored} {$post_check} {$limit}");
```

### 🟠 SQLI — `core/Wpil/Error.php:2033` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Error.php
+++ b/core/Wpil/Error.php
@@ -2033 +2033 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query("UPDATE {$wpdb->prefix}wpil_broken_links SET `code` = 768, `ignore_link` = 1 WHERE `id` IN (" . implode(',', $links) . ")");
```

### 🟠 SQLI — `core/Wpil/Error.php:2056` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->get_col with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Error.php
+++ b/core/Wpil/Error.php
@@ -2056 +2056 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $selected_links )   /* never interpolate raw */
         $selected_links = $wpdb->get_col("SELECT DISTINCT `url` FROM {$wpdb->prefix}wpil_broken_links WHERE `id` IN (" . implode(',', $links) . ")");
```

### 🟠 LFI — `core/Wpil/Export.php:1005` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -1005 +1005 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($dir . $filename, 'w');
```

### 🟠 LFI — `core/Wpil/Export.php:1057` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -1057 +1057 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($dir . $filename, 'a');
```

### 🟠 XSS — `core/Wpil/Table/Error.php:516` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, custom-df) agree tainted input reaches short_echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches short_echo

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -516 +516 @@
+                                                    // FIX: esc_html( $code )   /* or esc_attr / wp_kses_post depending on context */
                                                     <input type="checkbox" name="code" data-code="<?= $code ?>" <?= in_array($code, $current_codes) ? 'checked' : '' ?>> <?= Wpil_Error::getCodeMessage($code, true); ?>
```

### 🟠 XSS — `templates/report_tabs.php:52` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/templates/report_tabs.php
+++ b/templates/report_tabs.php
@@ -52 +52 @@
+        // FIX: esc_html( $_GET['codes'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="javascript:void(0)" class="button-primary csv_button  wpil-is-tooltipped wpil-no-scale" data-wpil-tooltip-read-time="6500" <?php echo Wpil_Toolbox::generate_tooltip_text('broken-link-report-export');?> data-type="error" id="wpil_cvs_export_button" <?php echo isset($_GET['codes']) && !empty($_GET['codes']) ? 'data-codes="' . implode(',', array_map(function($code){ return (int)$code; }, explode(',', $_GET['codes']))) . '"': ''; ?> data-file-name="<?php esc_attr_e('error-code-export.csv', 'wpil'); ?>">Export to CSV</a>
```

### 🟠 XSS — `templates/report_tabs_dashboard.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/templates/report_tabs_dashboard.php
+++ b/templates/report_tabs_dashboard.php
@@ -43 +43 @@
+        // FIX: esc_html( $_GET['codes'] )   /* or esc_attr / wp_kses_post depending on context */
         <a href="javascript:void(0)" class="button-primary csv_button" data-type="error" id="wpil_cvs_export_button" <?php echo isset($_GET['codes']) && !empty($_GET['codes']) ? 'data-codes="' . implode(',', array_map(function($code){ return (int)$code; }, explode(',', $_GET['codes']))) . '"': ''; ?> data-file-name="<?php esc_attr_e('error-code-export.csv', 'wpil'); ?>">Export to CSV</a>
```

### 🟡 SQLI — `core/Wpil/Error.php:1372` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Error.php
+++ b/core/Wpil/Error.php
@@ -1372 +1372 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $link )   /* never interpolate raw */
 $link = $wpdb->get_results("SELECT * FROM {$broken_links} WHERE `url` = '{$url}' && `ignore_link` = 1 LIMIT 1");
```

### 🟡 XSS — `templates/click_details_page.php:27` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/click_details_page.php
+++ b/templates/click_details_page.php
@@ -27 +27 @@
+// FIX: esc_html( $_POST['keywords'] )   /* or esc_attr / wp_kses_post depending on context */
 <textarea name="keywords" id="keywords_field"><?=!empty($_POST['keywords'])?sanitize_textarea_field($_POST['keywords']):''?></textarea>
```

### 🟢 SQLI — `core/Wpil/ClickTracker.php:531` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $query)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/core/Wpil/ClickTracker.php
+++ b/core/Wpil/ClickTracker.php
@@ -531 +531 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_var($query);
```

### 🟢 SQLI — `core/Wpil/ClickTracker.php:636` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $query)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/core/Wpil/ClickTracker.php
+++ b/core/Wpil/ClickTracker.php
@@ -636 +636 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_var($query);
```

### 🟢 HEADER_INJECTION — `core/Wpil/Export.php:47` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -47 +47 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header('Content-Disposition: attachment; filename="' . $filename . '"');
```

### 🟢 HEADER_INJECTION — `core/Wpil/Export.php:71` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -71 +71 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header('Content-Disposition: attachment; filename="' . $filename . '"');
```

### 🟢 HEADER_INJECTION — `core/Wpil/Export.php:106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -106 +106 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header('Content-Disposition: attachment; filename="' . $filename . '"');
```

### 🟢 HEADER_INJECTION — `core/Wpil/Export.php:119` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -119 +119 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header('Content-Disposition: attachment; filename="' . $filename . '"');
```

### 🟢 PATH_TRAVERSAL — `core/Wpil/Export.php:1055` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -1055 +1055 @@
+// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 fwrite($fp, $header);
```

### 🟢 HEADER_INJECTION — `core/Wpil/Export.php:1070` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -1070 +1070 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header('Content-disposition: attachment; filename=' . $filename);
```

### 🟢 PATH_TRAVERSAL — `core/Wpil/Export.php:1081` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -1081 +1081 @@
+// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 fwrite($fp, $data);
```

### 🟢 XSS — `core/Wpil/Tour.php:246` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Tour.php
+++ b/core/Wpil/Tour.php
@@ -246 +246 @@
+// FIX: esc_html( $progress )   /* or esc_attr / wp_kses_post depending on context */
 error_log("LinkWhisper Tours: Progress data: " . print_r($progress, true));
```

### ⚪ SQLI — `core/Wpil/AI.php:5961` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/AI.php
+++ b/core/Wpil/AI.php
@@ -5961 +5961 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results("SELECT `post_id`, `post_type` FROM {$summarized_posts}");
```

### ⚪ SQLI — `core/Wpil/AI.php:5963` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/AI.php
+++ b/core/Wpil/AI.php
@@ -5963 +5963 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results("SELECT `post_id`, `post_type` FROM {$embedding_data}");
```

### ⚪ SQLI — `core/Wpil/AI.php:5965` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/AI.php
+++ b/core/Wpil/AI.php
@@ -5965 +5965 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results("SELECT `post_id`, `post_type` FROM {$product_data}");
```

### ⚪ SQLI — `core/Wpil/AI.php:5967` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/AI.php
+++ b/core/Wpil/AI.php
@@ -5967 +5967 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results("SELECT `post_id`, `post_type` FROM {$keyword_data}");
```

### ⚪ SQLI — `core/Wpil/AI.php:5969` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/AI.php
+++ b/core/Wpil/AI.php
@@ -5969 +5969 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results("SELECT b.post_id, b.post_type FROM {$summarized_posts} a LEFT JOIN {$product_data} b ON a.post_id = b.post_id AND a.data_type = b.data_type WHERE b.post_id > 0");
```

### ⚪ SQLI — `core/Wpil/AI.php:5971` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/AI.php
+++ b/core/Wpil/AI.php
@@ -5971 +5971 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results("SELECT b.post_id, b.post_type FROM {$summarized_posts} a LEFT JOIN {$keyword_data} b ON a.post_id = b.post_id AND a.data_type = b.data_type WHERE b.post_id > 0");
```

### ⚪ SQLI — `core/Wpil/AI.php:5973` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/AI.php
+++ b/core/Wpil/AI.php
@@ -5973 +5973 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results("SELECT b.post_id, b.post_type FROM {$product_data} a LEFT JOIN {$keyword_data} b ON a.post_id = b.post_id AND a.data_type = b.data_type WHERE b.post_id > 0");
```

### ⚪ SQLI — `core/Wpil/AI.php:5975` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/AI.php
+++ b/core/Wpil/AI.php
@@ -5975 +5975 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
             $results = $wpdb->get_results(
```

### ⚪ XSS — `core/Wpil/Base.php:2671` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Base.php
+++ b/core/Wpil/Base.php
@@ -2671 +2671 @@
+                    // FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
                     <span><span><?php echo sprintf(__('%s post processing %s.', 'wpil'), $status, '<a href="' . admin_url("admin.php?page=link_whisper_settings") . '">' . __('not set', 'wpil') . '</a>'); ?></span></span>
```

### ⚪ SQLI — `core/Wpil/Dashboard.php:594` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Dashboard.php
+++ b/core/Wpil/Dashboard.php
@@ -594 +594 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $hosts )   /* never interpolate raw */
         $hosts = $wpdb->get_results("SELECT host, count(host) as 'host_count' from {$table} WHERE host IS NOT NULL {$search} GROUP BY host ORDER BY host_count DESC {$limit}");
```

### ⚪ SQLI — `core/Wpil/Dashboard.php:605` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Dashboard.php
+++ b/core/Wpil/Dashboard.php
@@ -605 +605 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
         $result = (!empty($host_search)) ? $wpdb->get_results("SELECT * FROM {$table} WHERE host IS NOT NULL {$host_search} {$untargeted} {$search} {$ignored}"): array();
```

### ⚪ SQLI — `core/Wpil/Error.php:1741` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Error.php
+++ b/core/Wpil/Error.php
@@ -1741 +1741 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $links )   /* never interpolate raw */
         $links = $wpdb->get_results("SELECT `link_id`, `post_id`, `post_type`, `clean_url`, `raw_url`, `anchor`, `raw_anchor` FROM {$links_table} WHERE `broken_link_scanned` = {$option} AND `location` = 'content' {$snooze_where} LIMIT 10");
```

### ⚪ SQLI — `core/Wpil/Error.php:1744` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Error.php
+++ b/core/Wpil/Error.php
@@ -1744 +1744 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $links )   /* never interpolate raw */
         if(empty($links) && !empty($wpdb->get_var("SELECT count(*) FROM {$wpdb->prefix}wpil_broken_links"))){
```

### ⚪ SQLI — `core/Wpil/Error.php:1838` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Error.php
+++ b/core/Wpil/Error.php
@@ -1838 +1838 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $links )   /* never interpolate raw */
             $links = $wpdb->get_results("SELECT * FROM {$broken_links} WHERE `check_count` < 10 && `ignore_link` = 0 {$snooze_where} ORDER BY `last_checked` ASC LIMIT 10");
```

### ⚪ SQLI — `core/Wpil/Error.php:1840` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Error.php
+++ b/core/Wpil/Error.php
@@ -1840 +1840 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $links )   /* never interpolate raw */
             $links = $wpdb->get_results("SELECT * FROM {$broken_links} WHERE `check_count` < 10 {$snooze_where} ORDER BY `last_checked` ASC LIMIT 10");
```

### ⚪ SQLI — `core/Wpil/Error.php:2225` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Error.php
+++ b/core/Wpil/Error.php
@@ -2225 +2225 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $links )   /* never interpolate raw */
         $links = $wpdb->get_results("SELECT * FROM {$table} WHERE (`code` < 200 OR `code` > 399 AND `code` < 510 OR `url` = '{{wpil-empty-url}}') AND `check_count` > 9 AND `ignore_link` < 1");
```

### ⚪ SQLI — `core/Wpil/Export.php:936` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -936 +936 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
         $count = $wpdb->get_var("SELECT COUNT(ID) FROM {$wpdb->posts}");
```

### ⚪ SQLI — `core/Wpil/TargetKeyword.php:4018` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/TargetKeyword.php
+++ b/core/Wpil/TargetKeyword.php
@@ -4018 +4018 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $deleted )   /* never interpolate raw */
                 $deleted = !empty($wpdb->query("DELETE FROM {$target_keywords} WHERE `keyword_index` IN {$ids}"));
```

### ⚪ XSS — `templates/link_report_v2.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/link_report_v2.php
+++ b/templates/link_report_v2.php
@@ -65 +65 @@
+                    // FIX: esc_html( $_GET['link_relation'] )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="wpil-is-tooltipped wpil-no-scale wpil-tooltip-target-child wpil-tooltip-target.linkingstats <?php echo (isset($_GET['link_relation'])) ? 'wpil-show-relation': '';?> <?php echo 'wpil-column-count-'.Wpil_Report::get_report_dropdown_column_count();?> <?php echo (Wpil_Settings::get_generate_quick_links()) ? 'wpil-load-quick-links wait-quicklinks': '';?>" style="display:inline-block" <?php echo Wpil_Toolbox::generate_tooltip_text('link-report-table'); ?>>
```

### ⚪ XSS — `templates/report_dashboard--old.php:350` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/report_dashboard--old.php
+++ b/templates/report_dashboard--old.php
@@ -350 +350 @@
+                // FIX: esc_html( $loading )   /* or esc_attr / wp_kses_post depending on context */
                 <div id="report_dashboard <?php echo ($loading) && false ? 'wpil-dashboard-report-is-loading': '';?> ">
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Wpil/Base.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_email_offer_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_email_offer_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Wpil/Base.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:signed_up_email_offer_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_signed_up_email_offer_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Wpil/Base.php:28` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_premium_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_premium_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Wpil/Base.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Wpil/Base.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:perm_dismiss_review_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_perm_dismiss_review_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Wpil/Error.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpil_error_reset_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxErrorResetData() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Wpil/Error.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpil_error_process`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajaxErrorProcess() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Wpil/Error.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpil_ignore_error_links`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajaxIgnoreLinks() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Wpil/Report.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:reset_report_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_reset_report_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/Wpil/Report.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:process_report_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_process_report_data() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `core/Wpil/ClickTracker.php:618` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [interprocedural (param $order/$orderby/$range/$type)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/core/Wpil/ClickTracker.php
+++ b/core/Wpil/ClickTracker.php
@@ -618 +618 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results($query);
```

### ⚫ SQLI — `core/Wpil/Dashboard.php:942` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Dashboard.php
+++ b/core/Wpil/Dashboard.php
@@ -942 +942 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
                 $result = $wpdb->get_results("SELECT *, COUNT(*) as 'link_count' FROM {$links_table} WHERE host IS NOT NULL {$host} {$search} {$ignored} {$untargeted} {$post_check}");
```

### ⚫ SQLI — `core/Wpil/Dashboard.php:1042` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Dashboard.php
+++ b/core/Wpil/Dashboard.php
@@ -1042 +1042 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
                 $result = $wpdb->get_results("SELECT * FROM {$links_table} WHERE host IS NOT NULL {$host} {$search} {$untargeted} {$ignored}");
```

### ⚫ LFI — `core/Wpil/Toolbox.php:2259` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Toolbox.php
+++ b/core/Wpil/Toolbox.php
@@ -2259 +2259 @@
+            // FIX: use an allowlist; validate_file($raw) and restrict to a known base dir
             $raw = file_get_contents('php://input');
```

### ⚫ SQLI — `core/Wpil/ClickTracker.php:495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $order/$orderby/$search)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/core/Wpil/ClickTracker.php
+++ b/core/Wpil/ClickTracker.php
@@ -495 +495 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->get_results($query);
```

### ⚫ PATH_TRAVERSAL — `core/Wpil/Export.php:1503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $data)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Export.php
+++ b/core/Wpil/Export.php
@@ -1503 +1503 @@
+// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 fwrite($fp, $export_data);
```

### ⚫ XSS — `core/Wpil/Settings.php:1080` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Settings.php
+++ b/core/Wpil/Settings.php
@@ -1080 +1080 @@
+                    // FIX: esc_html( $active )   /* or esc_attr / wp_kses_post depending on context */
                     <div class="current-credits" style="<?php echo $active ? '': 'display:none'; ?>"><?php echo 'Current Plan Credits: ' . $credits;?></div>
```

### ⚫ XSS — `core/Wpil/Base.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Base.php
+++ b/core/Wpil/Base.php
@@ -354 +354 @@
+            // FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
             <div class="lw-widget-content" data-nonce="<?php echo esc_attr($nonce); ?>">
```

### ⚫ SQLI — `core/Wpil/Error.php:2243` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Error.php
+++ b/core/Wpil/Error.php
@@ -2243 +2243 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $links )   /* never interpolate raw */
         $links = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$broken_link_table} WHERE `post_id` = %d AND `post_type` = %s", $post->id, $post->type));
```

### ⚫ XSS — `core/Wpil/Settings.php:663` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Settings.php
+++ b/core/Wpil/Settings.php
@@ -663 +663 @@
+                            // FIX: esc_html( $credits )   /* or esc_attr / wp_kses_post depending on context */
                             <span class="lw-credit-number-inline"><?php echo number_format((!empty($credits) ? (int) $credits: 0)); ?></span>
```

### ⚫ XSS — `core/Wpil/Settings.php:1020` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Settings.php
+++ b/core/Wpil/Settings.php
@@ -1020 +1020 @@
+                        // FIX: esc_html( $active )   /* or esc_attr / wp_kses_post depending on context */
                         <li><div class="current-credits" style="<?php echo $active ? '': 'display:none'; ?>"><?php echo esc_html('Current Plan Credits: ' . (int) $credits);?></div></li>
```

### ⚫ XSS — `core/Wpil/Settings.php:1046` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Settings.php
+++ b/core/Wpil/Settings.php
@@ -1046 +1046 @@
+                        // FIX: esc_html( $active )   /* or esc_attr / wp_kses_post depending on context */
                         <li><div class="current-credits" style="<?php echo $active ? '': 'display:none'; ?>"><?php echo esc_html('Current Plan Credits: ' . (int) $credits);?></div></li>
```

### ⚫ XSS — `core/Wpil/Settings.php:2093` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Settings.php
+++ b/core/Wpil/Settings.php
@@ -2093 +2093 @@
+        // FIX: esc_html( $credits )   /* or esc_attr / wp_kses_post depending on context */
         <div id="credit-status-display"><svg xmlns="http://www.w3.org/2000/svg" class="wpil-credit-icon" viewBox="0 0 512 512"><!--!Font Awesome Free 6.7.2 by @fontawesome - https://fontawesome.com License - https://fontawesome.com/license/free Copyright 2025 Fonticons, Inc.--><path d="M512 80c0 18-14.3 34.6-38.4 48c-29.1 16.1-72.5 27.5-122.3 30.9c-3.7-1.8-7.4-3.5-11.3-5C300.6 137.4 248.2 128 192 128c-8.3 0-16.4 .2-24.5 .6l-1.1-.6C142.3 114.6 128 98 128 80c0-44.2 86-80 192-80S512 35.8 512 80zM160.7 161.1c10.2-.7 20.7-1.1 31.3-1.1c62.2 0 117.4 12.3 152.5 31.4C369.3 204.9 384 221.7 384 240c0 4-.7 7.9-2.1 11.7c-4.6 13.2-17 25.3-35 35.5c0 0 0 0 0 0c-.1 .1-.3 .1-.4 .2c0 0 0 0 0 0s0 0 0 0c-.3 .2-.6 .3-.9 .5c-35 19.4-90.8 32-153.6 32c-59.6 0-112.9-11.3-148.2-29.1c-1.9-.9-3.7-1.9-5.5-2.9C14.3 274.6 0 258 0 240c0-34.8 53.4-64.5 128-75.4c10.5-1.5 21.4-2.7 32.7-3.5zM416 240c0-21.9-10.6-39.9-24.1-53.4c28.3-4.4 54.2-11.4 76.2-20.5c16.3-6.8 31.5-15.2 43.9-25.5l0 35.4c0 19.3-16.5 37.1-43.8 50.9c-14.6 7.4-32.4 13.7-52.4 18.5c.1-1.8 .2-3.5 .2-5.3zm-32 96c0 18-14.3 34.6-38.4 48c-1.8 1-3.6 1.9-5.5 2.9C304.9 404.7 251.6 416 192 416c-62.8 0-118.6-12.6-153.6-32C14.3 370.6 0 354 0 336l0-35.4c12.5 10.3 27.6 18.7 43.9 25.5C83.4 342.6 135.8 352 192 352s108.6-9.4 148.1-25.9c7.8-3.2 15.3-6.9 22.4-10.9c6.1-3.4 11.8-7.2 17.2-11.2c1.5-1.1 2.9-2.3 4.3-3.4l0 3.4 0 5.7 0 26.3zm32 0l0-32 0-25.9c19-4.2 36.5-9.5 52.1-16c16.3-6.8 31.5-15.2 43.9-25.5l0 35.4c0 10.5-5 21-14.9 30.9c-16.3 16.3-45 29.7-81.3 38.4c.1-1.7 .2-3.5 .2-5.3zM192 448c56.2 0 108.6-9.4 148.1-25.9c16.3-6.8 31.5-15.2 43.9-25.5l0 35.4c0 44.2-86 80-192 80S0 476.2 0 432l0-35.4c12.5 10.3 27.6 18.7 43.9 25.5C83.4 438.6 135.8 448 192 448z"/></svg> <?php echo (int) $credits;?> AI Credits</div>
```

### ⚫ XSS — `core/Wpil/Settings.php:2105` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Settings.php
+++ b/core/Wpil/Settings.php
@@ -2105 +2105 @@
+                        // FIX: esc_html( $credits )   /* or esc_attr / wp_kses_post depending on context */
                         <span class="balance-amount"><?php echo (int)$credits; ?> credits</span>
```

### ⚫ XSS — `core/Wpil/Table/Domain.php:393` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Domain.php
+++ b/core/Wpil/Table/Domain.php
@@ -393 +393 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr($_REQUEST['orderby']) . '" />';
```

### ⚫ XSS — `core/Wpil/Table/Domain.php:396` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Domain.php
+++ b/core/Wpil/Table/Domain.php
@@ -396 +396 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr($_REQUEST['order']) . '" />';
```

### ⚫ XSS — `core/Wpil/Table/Domain.php:399` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Domain.php
+++ b/core/Wpil/Table/Domain.php
@@ -399 +399 @@
+            // FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="post_mime_type" value="' . esc_attr($_REQUEST['post_mime_type']) . '" />';
```

### ⚫ XSS — `core/Wpil/Table/Domain.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Domain.php
+++ b/core/Wpil/Table/Domain.php
@@ -402 +402 @@
+            // FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="detached" value="' . esc_attr($_REQUEST['detached']) . '" />';
```

### ⚫ XSS — `core/Wpil/Table/Error.php:467` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -467 +467 @@
+                                        // FIX: esc_html( $_GET['codes'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="codes" value="<?php echo esc_attr(wp_unslash($_GET['codes'])); ?>" />
```

### ⚫ XSS — `core/Wpil/Table/Error.php:470` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -470 +470 @@
+                                        // FIX: esc_html( $_GET['post_type'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="post_type" value="<?php echo esc_attr(wp_unslash($_GET['post_type'])); ?>" />
```

### ⚫ XSS — `core/Wpil/Table/Error.php:473` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -473 +473 @@
+                                        // FIX: esc_html( $_GET['category'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="category" value="<?php echo (int)$_GET['category']; ?>" />
```

### ⚫ XSS — `core/Wpil/Table/Error.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -476 +476 @@
+                                        // FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="orderby" value="<?php echo esc_attr(wp_unslash($_GET['orderby'])); ?>" />
```

### ⚫ XSS — `core/Wpil/Table/Error.php:479` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -479 +479 @@
+                                        // FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="order" value="<?php echo esc_attr(wp_unslash($_GET['order'])); ?>" />
```

### ⚫ XSS — `core/Wpil/Table/Error.php:482` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -482 +482 @@
+                                        // FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="post_id" value="<?php echo (int)$_GET['post_id']; ?>" />
```

### ⚫ XSS — `core/Wpil/Table/Error.php:485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -485 +485 @@
+                                        // FIX: esc_html( $_GET['recommended'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="hidden" name="recommended" value="<?php echo esc_attr(wp_unslash($_GET['recommended'])); ?>" />
```

### ⚫ XSS — `core/Wpil/Table/Error.php:489` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -489 +489 @@
+                                        // FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
                                         <input type="search" id="wpil-error-search-input" name="s" value="<?php echo isset($_REQUEST['s']) ? esc_attr(wp_unslash($_REQUEST['s'])) : ''; ?>" placeholder="<?php esc_attr_e('Keyword or URL', 'wpil'); ?>" />
```

### ⚫ XSS — `core/Wpil/Table/Error.php:505` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -505 +505 @@
+                                    // FIX: esc_html( $_GET['post_id'] )   /* or esc_attr / wp_kses_post depending on context */
                                     <input type="hidden" class="current-post" value="<?php echo (isset($_GET['post_id']) && !empty($_GET['post_id'])) ? (int) $_GET['post_id']: 0; ?>">
```

### ⚫ XSS — `core/Wpil/Table/Error.php:511` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Error.php
+++ b/core/Wpil/Table/Error.php
@@ -511 +511 @@
+                                                    // FIX: esc_html( $codes )   /* or esc_attr / wp_kses_post depending on context */
                                                     <input type="checkbox" id="check_all_codes" class="check_all" <?php echo (count($codes) === count($current_codes)) ? 'checked' : '' ?>> <?php esc_html_e('Check All', 'wpil');?>
```

### ⚫ XSS — `core/Wpil/Table/Report.php:796` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Report.php
+++ b/core/Wpil/Table/Report.php
@@ -796 +796 @@
+            // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `core/Wpil/Table/Report.php:799` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Report.php
+++ b/core/Wpil/Table/Report.php
@@ -799 +799 @@
+            // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `core/Wpil/Table/Report.php:802` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Report.php
+++ b/core/Wpil/Table/Report.php
@@ -802 +802 @@
+            // FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `core/Wpil/Table/Report.php:805` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/Table/Report.php
+++ b/core/Wpil/Table/Report.php
@@ -805 +805 @@
+            // FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

### ⚫ SQLI — `core/Wpil/TargetKeyword.php:3323` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/TargetKeyword.php
+++ b/core/Wpil/TargetKeyword.php
@@ -3323 +3323 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $deleted )   /* never interpolate raw */
         $deleted = $wpdb->query($wpdb->prepare("DELETE FROM {$data_table} WHERE `post_id` = %d AND `post_type` = %s AND `keyword_type` = 'gsc-keyword' AND `checked` != 1 AND `save_date` < '{$save_date}'", $post->id, $post->type));
```

### ⚫ SQLI — `core/Wpil/TargetKeyword.php:4122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/Wpil/TargetKeyword.php
+++ b/core/Wpil/TargetKeyword.php
@@ -4122 +4122 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $deleted )   /* never interpolate raw */
                 $deleted = !empty($wpdb->query($wpdb->prepare("DELETE FROM {$target_keywords} WHERE `keyword_index` IN ({$ids}) AND `post_id` = %d AND `post_type` = %s", $post_id, $post_type)));
```

---

```
======================================
Round Summary

Target:          link-whisper
Version:         0.9.6
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      51  FalsePositives(x-verified): 34
Root Cause:      $click_data = $wpdb->get_results($query);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
