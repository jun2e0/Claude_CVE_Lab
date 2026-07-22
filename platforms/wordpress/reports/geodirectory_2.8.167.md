# Vulnerability Scan Report — `geodirectory` v2.8.167

- Generated: 2026-07-22 08:14:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `541841946f40cdba1ca5eb331c36a5d2efc15c1dd21b44d762d8116b8165e686`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 8 |
| 🟢 likely_true_positive_dataflow | 18 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 12 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/admin/class-geodir-admin-import-export.php:228` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-import-export.php
+++ b/includes/admin/class-geodir-admin-import-export.php
@@ -228 +228 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 if ( ( $handle = fopen( $target_path, "r" ) ) !== false ) {
```

### 🟠 LFI — `includes/admin/class-geodir-admin-import-export.php:378` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches fopen with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-import-export.php
+++ b/includes/admin/class-geodir-admin-import-export.php
@@ -378 +378 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 if ( ( $handle = fopen( $target_path, "r" ) ) !== false ) {
```

### 🟠 XSS — `includes/admin/class-geodir-admin-taxonomies.php:456` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-taxonomies.php
+++ b/includes/admin/class-geodir-admin-taxonomies.php
@@ -456 +456 @@
+        // FIX: esc_html( $_REQUEST['tag_ID'] )   /* or esc_attr / wp_kses_post depending on context */
         if ( ! empty( $_REQUEST['tag_ID'] ) ) { ?><div class="description wrap geodirectory" style="margin-bottom:0"><?php _e( 'Available Tags:.', 'geodirectory' ); ?> <?php echo GeoDir_SEO::helper_tags( 'location_tags' ); ?></div><?php }
```

### 🟠 XSS — `includes/class-geodir-ajax.php:1146` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $field)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-ajax.php
+++ b/includes/class-geodir-ajax.php
@@ -1146 +1146 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🟠 XSS — `includes/widgets/class-geodir-widget-best-of.php:722` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [interprocedural (param $instance)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/widgets/class-geodir-widget-best-of.php
+++ b/includes/widgets/class-geodir-widget-best-of.php
@@ -722 +722 @@
+				// FIX: esc_html( $is_ajax )   /* or esc_attr / wp_kses_post depending on context */
 				if ( ! $is_ajax || isset( $_REQUEST['shortcode'] ) ) echo $nav_html;
```

### 🟡 SQLI — `includes/admin/class-geodir-admin-report-post-list-table.php:192` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-report-post-list-table.php
+++ b/includes/admin/class-geodir-admin-report-post-list-table.php
@@ -192 +192 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->items = $wpdb->get_results( "SELECT p.post_title, p.post_author, p.post_status, p.post_date, r.* {$commmon_sql} {$_orderby} {$_limit}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- All items secure.
```

### 🟡 XSS — `includes/admin/views/html-admin-settings.php:18` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/views/html-admin-settings.php
+++ b/includes/admin/views/html-admin-settings.php
@@ -18 +18 @@
+// FIX: esc_html( $cpt )   /* or esc_attr / wp_kses_post depending on context */
 echo '<a href="' . admin_url( 'edit.php?post_type=' . $cpt . '&page='.$cpt.'-settings&tab=' . $name ) . '" class="nav-tab ' . ( $current_tab == $name ? 'nav-tab-active' : '' ) . '">' . $label . '</a>';
```

### 🟡 SQLI — `includes/class-geodir-query.php:715` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-query.php
+++ b/includes/class-geodir-query.php
@@ -715 +715 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $term_results )   /* never interpolate raw */
 $term_results = $wpdb->get_results( $term_sql );
```

### 🟡 XSS — `includes/core-functions.php:1210` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/core-functions.php
+++ b/includes/core-functions.php
@@ -1210 +1210 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo geodir_get_template_html( $template, $args  );
```

### 🟡 XSS — `includes/core-functions.php:1293` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/core-functions.php
+++ b/includes/core-functions.php
@@ -1293 +1293 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo geodir_get_template_html( $template, $args );
```

### 🟡 XSS — `includes/widgets/class-geodir-widget-listings.php:1741` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/class-geodir-widget-listings.php
+++ b/includes/widgets/class-geodir-widget-listings.php
@@ -1741 +1741 @@
+// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 echo $class;
```

### 🟡 XSS — `includes/widgets/class-geodir-widget-listings.php:1787` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/class-geodir-widget-listings.php
+++ b/includes/widgets/class-geodir-widget-listings.php
@@ -1787 +1787 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo geodir_get_template_html(
```

### 🟡 XSS — `includes/widgets/class-geodir-widget-listings.php:1850` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/widgets/class-geodir-widget-listings.php
+++ b/includes/widgets/class-geodir-widget-listings.php
@@ -1850 +1850 @@
+// FIX: esc_html( $view_all_link )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="geodir-widget-bottom text-center">' . $view_all_link . '</div>';
```

### 🟢 SQLI — `includes/admin/admin-functions.php:450` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $column/$db)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/includes/admin/admin-functions.php
+++ b/includes/admin/admin-functions.php
@@ -450 +450 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $wpdb->query( "ALTER TABLE `$db` ADD `$column` $column_attr" );
```

### 🟢 SQLI — `includes/admin/class-geodir-admin-import-export.php:895` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $per_page/$post_type)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-import-export.php
+++ b/includes/admin/class-geodir-admin-import-export.php
@@ -895 +895 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $all_objects )   /* never interpolate raw */
 $all_objects         = $wpdb->get_results( $cols_sql );
```

### 🟢 SQLI — `includes/admin/class-geodir-admin-import-export.php:929` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $per_page/$post_type)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-import-export.php
+++ b/includes/admin/class-geodir-admin-import-export.php
@@ -929 +929 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = (array) $wpdb->get_results( $query, ARRAY_A );
```

### 🟢 LFI — `includes/admin/class-geodir-admin-import-export.php:967` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $csv_data/$file_path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-import-export.php
+++ b/includes/admin/class-geodir-admin-import-export.php
@@ -967 +967 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file = fopen( $file_path, $mode );
```

### 🟢 XSS — `includes/admin/class-geodir-admin-post-view.php:370` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-post-view.php
+++ b/includes/admin/class-geodir-admin-post-view.php
@@ -370 +370 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 <div class="gtd-form_row clearfix" id="<?php echo $id; ?>dropbox"
```

### 🟢 XSS — `includes/admin/class-geodir-admin-post-view.php:375` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-post-view.php
+++ b/includes/admin/class-geodir-admin-post-view.php
@@ -375 +375 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 id="<?php echo $id; ?>plupload-upload-ui">
```

### 🟢 XSS — `includes/admin/class-geodir-admin-post-view.php:380` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-post-view.php
+++ b/includes/admin/class-geodir-admin-post-view.php
@@ -380 +380 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 id="ajaxnonceplu<?php echo wp_create_nonce( $id . 'pluploadan' ); ?>"></span>
```

### 🟢 XSS — `includes/admin/class-geodir-admin-post-view.php:385` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-post-view.php
+++ b/includes/admin/class-geodir-admin-post-view.php
@@ -385 +385 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 id="<?php echo $id; ?>plupload-thumbs" style="border-top:1px solid #ccc; padding-top:10px;">
```

### 🟢 XSS — `includes/admin/class-geodir-admin-post-view.php:410` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-post-view.php
+++ b/includes/admin/class-geodir-admin-post-view.php
@@ -410 +410 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 <span id="<?php echo $id; ?>upload-error" style="display:none"></span>
```

### 🟢 SQLI — `includes/admin/settings/class-geodir-settings-cpt-cf.php:2238` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $field)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-geodir-settings-cpt-cf.php
+++ b/includes/admin/settings/class-geodir-settings-cpt-cf.php
@@ -2238 +2238 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $alter_result )   /* never interpolate raw */
 $alter_result = $wpdb->query( $meta_field_add );
```

### 🟢 SQLI — `includes/admin/settings/class-geodir-settings-cpt-cf.php:2301` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $field)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/includes/admin/settings/class-geodir-settings-cpt-cf.php
+++ b/includes/admin/settings/class-geodir-settings-cpt-cf.php
@@ -2301 +2301 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( "ALTER TABLE {$table} CHANGE `" . $field->htmlvar_name . "` `" . $field->htmlvar_name . "` " . trim( $column_format ) );
```

### 🟢 SSRF — `includes/class-geodir-media.php:813` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-media.php
+++ b/includes/class-geodir-media.php
@@ -813 +813 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, array( 'timeout' => $timeout, 'stream' => true, 'filename' => $tmpfname ) );
```

### 🟢 SQLI — `includes/core-functions.php:544` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $column/$db)]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/includes/core-functions.php
+++ b/includes/core-functions.php
@@ -544 +544 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $columns )   /* never interpolate raw */
 $columns = $wpdb->get_col( "show columns from $db" );
```

### 🟢 XSS — `includes/custom-fields/input-functions-aui.php:2515` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/custom-fields/input-functions-aui.php
+++ b/includes/custom-fields/input-functions-aui.php
@@ -2515 +2515 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 <label for="<?php echo $id; ?>" class="<?php echo $horizontal ? '  col-sm-2 col-form-label' : '';?>">
```

### 🟢 XSS — `includes/custom-fields/input-functions.php:1967` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/custom-fields/input-functions.php
+++ b/includes/custom-fields/input-functions.php
@@ -1967 +1967 @@
+// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 <label for="<?php echo $id; ?>">
```

### 🟢 SQLI — `includes/post-functions.php:63` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $post_id)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/includes/post-functions.php
+++ b/includes/post-functions.php
@@ -63 +63 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $post_detail )   /* never interpolate raw */
 $post_detail = $wpdb->get_row( $query );
```

### 🟢 LFI — `includes/template-functions.php:143` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $args)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/template-functions.php
+++ b/includes/template-functions.php
@@ -143 +143 @@
+// FIX: use an allowlist; validate_file($located) and restrict to a known base dir
 include $located;
```

### 🟢 XSS — `includes/widgets/class-geodir-widget-tags.php:1122` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $params)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/widgets/class-geodir-widget-tags.php
+++ b/includes/widgets/class-geodir-widget-tags.php
@@ -1122 +1122 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🔵 XSS — `includes/class-geodir-ajax.php:1042` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-ajax.php
+++ b/includes/class-geodir-ajax.php
@@ -1042 +1042 @@
+				// FIX: esc_html( $cfs )   /* or esc_attr / wp_kses_post depending on context */
 				echo $cfs->output_custom_field_setting_item($result);
```

### ⚪ XSS — `includes/admin/class-geodir-admin-taxonomies.php:379` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-taxonomies.php
+++ b/includes/admin/class-geodir-admin-taxonomies.php
@@ -379 +379 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             <td><?php echo $this->render_cat_default_img( $cat_default_img ); ?></td>
```

### ⚪ XSS — `includes/admin/class-geodir-admin-taxonomies.php:384` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-taxonomies.php
+++ b/includes/admin/class-geodir-admin-taxonomies.php
@@ -384 +384 @@
+            // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
             <td><?php echo $this->render_cat_icon( $cat_icon ); ?></td>
```

## Cross-verified false positives

### ⚫ SQLI — `includes/general-functions.php:1230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $query_args)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/general-functions.php
+++ b/includes/general-functions.php
@@ -1230 +1230 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results( $sql );
```

### ⚫ FILE_UPLOAD — `includes/class-geodir-media.php:119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches wp_handle_upload, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-media.php
+++ b/includes/class-geodir-media.php
@@ -119 +119 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$status = wp_handle_upload( $fixed_file, array(
```

### ⚫ XSS — `includes/admin/class-geodir-admin-report-post-list-table.php:542` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-geodir-admin-report-post-list-table.php
+++ b/includes/admin/class-geodir-admin-report-post-list-table.php
@@ -542 +542 @@
+// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 <input type="hidden" name="_wp_http_referer" value="<?php echo esc_attr( remove_query_arg( '_wp_http_referer', wp_unslash( $_SERVER['REQUEST_URI'] ) ) ); ?>" />
```

### ⚫ SQLI — `includes/class-geodir-ajax.php:1037` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-ajax.php
+++ b/includes/class-geodir-ajax.php
@@ -1037 +1037 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $fields )   /* never interpolate raw */
 			$fields = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM " . GEODIR_CUSTOM_SORT_FIELDS_TABLE . " WHERE id = %d OR tab_parent = %d ORDER BY sort_order ASC", array( $result, $result ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/class-geodir-auth.php:336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-auth.php
+++ b/includes/class-geodir-auth.php
@@ -336 +336 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 				wp_redirect( esc_url_raw( $this->build_url( $data, 'authorize' ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/class-geodir-auth.php:341` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-auth.php
+++ b/includes/class-geodir-auth.php
@@ -341 +341 @@
+				// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 				wp_redirect( esc_url_raw( $this->build_url( $data, 'login' ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/class-geodir-auth.php:367` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** auth, capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-auth.php
+++ b/includes/class-geodir-auth.php
@@ -367 +367 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $data['user_id'], home_url() ) )
 					wp_redirect( esc_url_raw( add_query_arg( array( 'success' => 1, 'user_id' => geodir_clean( $data['user_id'] ) ), $this->get_formatted_url( $data['return_url'] ) ) ) );
```

### ⚫ OPEN_REDIRECT — `includes/class-geodir-auth.php:452` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-auth.php
+++ b/includes/class-geodir-auth.php
@@ -452 +452 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 					wp_redirect( wp_validate_redirect( apply_filters( 'geodir_login_redirect', remove_query_arg( 'gd_error', $redirect ), $user ), get_author_posts_url( $user->ID ) ) );
```

### ⚫ XSS — `includes/class-geodir-report-post.php:192` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-geodir-report-post.php
+++ b/includes/class-geodir-report-post.php
@@ -192 +192 @@
+			// FIX: esc_html( $_REQUEST['paged'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="paged" value="<?php echo esc_attr( absint( $_REQUEST['paged'] ) ); ?>" />
```

### ⚫ XSS — `includes/custom-fields/input-functions.php:1699` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/custom-fields/input-functions.php
+++ b/includes/custom-fields/input-functions.php
@@ -1699 +1699 @@
+                // FIX: esc_html( $cf['type'] )   /* or esc_attr / wp_kses_post depending on context */
                 <select field_type="<?php echo $cf['type']; ?>" name="tax_input[<?php echo wp_strip_all_tags( esc_attr($post_type ) ) ."_tags"; ?>][]" id="<?php echo $cf['name']; ?>" multiple="multiple" class="geodir_textfield textfield geodir-select-tags" data-placeholder="<?php echo esc_attr( $placeholder ); ?>" spellcheck="<?php echo $spellcheck; ?>">
```

### ⚫ XSS — `templates/auth/form-login.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/auth/form-login.php
+++ b/templates/auth/form-login.php
@@ -37 +37 @@
+		// FIX: esc_html( $_POST['username'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="text" class="input-text" name="username" id="username" value="<?php echo ( ! empty( $_POST['username'] ) ) ? esc_attr( $_POST['username'] ) : ''; ?>" /><?php //@codingStandardsIgnoreLine ?>
```

### ⚫ XSS — `templates/bootstrap/map/map-add-listing.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/bootstrap/map/map-add-listing.php
+++ b/templates/bootstrap/map/map-add-listing.php
@@ -110 +110 @@
+    // FIX: esc_html( $prefix )   /* or esc_attr / wp_kses_post depending on context */
     var <?php echo $prefix;?>CITY_MAP_ZOOMING_FACT = <?php echo ( $mapzoom ) ? absint( $mapzoom ) : 12;?>;
```

---

```
======================================
Round Summary

Target:          geodirectory
Version:         2.8.167
Finding:         lfi via fopen
Status:          likely_true_positive
Candidates:      34  FalsePositives(x-verified): 12
Root Cause:      if ( ( $handle = fopen( $target_path, "r" ) ) !== false ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
