# Vulnerability Scan Report — `wp-data-access` v5.5.77

- Generated: 2026-07-22 08:13:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10c2c23195f8c8609c7ea4dc4a7e64a3cf7c0b5ae295dbcb7891978c5faf747f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 18 |
| 🟢 likely_true_positive_dataflow | 11 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 33 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `WPDataAccess/API/WPDA_AI.php:178` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_AI.php
+++ b/WPDataAccess/API/WPDA_AI.php
@@ -178 +178 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $sql_cmd )   /* never interpolate raw */
 $sql_cmd = $wpdadb->get_results( "SHOW CREATE TABLE `{$table_name}`", 'ARRAY_N' );
```

### 🟠 SQLI — `WPDataAccess/API/WPDA_Apps.php:1437` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_results with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Apps.php
+++ b/WPDataAccess/API/WPDA_Apps.php
@@ -1437 +1437 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $chart_data )   /* never interpolate raw */
 $chart_data = $wpdadb->get_results( $query, 'ARRAY_A' );
```

### 🟡 SQLI — `WPDataAccess/CSV_Files/WPDA_CSV_Import.php:353` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/CSV_Files/WPDA_CSV_Import.php
+++ b/WPDataAccess/CSV_Files/WPDA_CSV_Import.php
@@ -353 +353 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 $wpdadb->query(
```

### 🟡 LFI — `WPDataAccess/CSV_Files/WPDA_CSV_Import.php:404` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/CSV_Files/WPDA_CSV_Import.php
+++ b/WPDataAccess/CSV_Files/WPDA_CSV_Import.php
@@ -404 +404 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 if ( false !== ( $fp = fopen( $file_name, 'rb' ) ) ) { // phpcs:ignore
```

### 🟡 SQLI — `WPDataAccess/CSV_Files/WPDA_CSV_Import.php:496` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/CSV_Files/WPDA_CSV_Import.php
+++ b/WPDataAccess/CSV_Files/WPDA_CSV_Import.php
@@ -496 +496 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 if ( false === $wpdadb->query( $insert ) ) {
```

### 🟡 SQLI — `WPDataAccess/Connection/WPDADB.php:517` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Connection/WPDADB.php
+++ b/WPDataAccess/Connection/WPDADB.php
@@ -517 +517 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 $wpdadb->get_results( $query, 'ARRAY_A' );
```

### 🟡 SQLI — `WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php:85` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php
+++ b/WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php
@@ -85 +85 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 echo json_encode( $wpdadb->get_results( $query, 'ARRAY_A' ) );
```

### 🟡 SQLI — `WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php:159` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php
+++ b/WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php
@@ -159 +159 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 echo json_encode( $wpdadb->get_results( $query, 'ARRAY_A' ) );
```

### 🟡 SQLI — `WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php:202` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php
+++ b/WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php
@@ -202 +202 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 echo json_encode( $wpdadb->get_results( $query, 'ARRAY_A' ) );
```

### 🟡 SQLI — `WPDataAccess/Data_Tables/WPDA_Data_Tables.php:989` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Data_Tables/WPDA_Data_Tables.php
+++ b/WPDataAccess/Data_Tables/WPDA_Data_Tables.php
@@ -989 +989 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdadb->get_results( $query, 'ARRAY_N' );
```

### 🟡 SQLI — `WPDataAccess/Global_Search/WPDA_Global_Search.php:932` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Global_Search/WPDA_Global_Search.php
+++ b/WPDataAccess/Global_Search/WPDA_Global_Search.php
@@ -932 +932 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 $wpdadb->get_results( $query, 'ARRAY_A' );
```

### 🟡 SQLI — `WPDataAccess/List_Table/WPDA_List_Table_Menu.php:945` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/List_Table/WPDA_List_Table_Menu.php
+++ b/WPDataAccess/List_Table/WPDA_List_Table_Menu.php
@@ -945 +945 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 $wpdadb->query( "optimize table `{$optimize_table_name}`" );
```

### 🟡 LFI — `WPDataAccess/Plugin_Table_Models/WPDA_CSV_Uploads_Model.php:139` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Plugin_Table_Models/WPDA_CSV_Uploads_Model.php
+++ b/WPDataAccess/Plugin_Table_Models/WPDA_CSV_Uploads_Model.php
@@ -139 +139 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 if ( false !== ( $fp = fopen( $file_name, 'rb' ) ) ) { // phpcs:ignore
```

### 🟡 SQLI — `WPDataAccess/Utilities/WPDA_Table_Actions.php:166` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Utilities/WPDA_Table_Actions.php
+++ b/WPDataAccess/Utilities/WPDA_Table_Actions.php
@@ -166 +166 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->table_structure = $wpdadb->get_results( $query, 'ARRAY_A' );
```

### 🟡 SQLI — `WPDataAccess/Utilities/WPDA_Table_Actions.php:170` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Utilities/WPDA_Table_Actions.php
+++ b/WPDataAccess/Utilities/WPDA_Table_Actions.php
@@ -170 +170 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $create_table )   /* never interpolate raw */
 $create_table = $wpdadb->get_results( $query, 'ARRAY_A' );
```

### 🟡 SQLI — `WPDataAccess/Utilities/WPDA_Table_Actions.php:185` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Utilities/WPDA_Table_Actions.php
+++ b/WPDataAccess/Utilities/WPDA_Table_Actions.php
@@ -185 +185 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->indexes = $wpdadb->get_results( $query, 'ARRAY_A' );
```

### 🟡 SQLI — `WPDataAccess/Utilities/WPDA_Table_Actions.php:197` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Utilities/WPDA_Table_Actions.php
+++ b/WPDataAccess/Utilities/WPDA_Table_Actions.php
@@ -197 +197 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->foreign_keys = $wpdadb->get_results( $query, 'ARRAY_A' );
```

### 🟡 SQLI — `WPDataAccess/Utilities/WPDA_Table_Actions.php:204` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Utilities/WPDA_Table_Actions.php
+++ b/WPDataAccess/Utilities/WPDA_Table_Actions.php
@@ -204 +204 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $create_table )   /* never interpolate raw */
 $create_table = $wpdadb->get_results( $query, 'ARRAY_A' );
```

### 🟡 XSS — `WPDataAccess/Wordpress_Original/WP_List_Table.php:799` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Wordpress_Original/WP_List_Table.php
+++ b/WPDataAccess/Wordpress_Original/WP_List_Table.php
@@ -799 +799 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟡 SQLI — `includes/class-wp-data-access.php:309` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-wp-data-access.php
+++ b/includes/class-wp-data-access.php
@@ -309 +309 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 $wpdadb->query( 'create function wpda_get_wp_user_id() returns integer deterministic no sql return @wpda_wp_user_id' );
```

### 🟢 LFI — `WPDataAccess/CSV_Files/WPDA_CSV_Import.php:592` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/CSV_Files/WPDA_CSV_Import.php
+++ b/WPDataAccess/CSV_Files/WPDA_CSV_Import.php
@@ -592 +592 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = $this->file_pointer = fopen( $temp_file_name, 'rb' ); // phpcs:ignore
```

### 🟢 PATH_TRAVERSAL — `WPDataAccess/CSV_Files/WPDA_CSV_Import.php:627` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/CSV_Files/WPDA_CSV_Import.php
+++ b/WPDataAccess/CSV_Files/WPDA_CSV_Import.php
@@ -627 +627 @@
+// FIX: sanitize_file_name( basename( $oldrow[0] ) ) + base-dir containment check
 unlink( WPDA::get_plugin_upload_dir() . $oldrow[0]->csv_real_file_name ); // phpcs:ignore
```

### 🟢 PATH_TRAVERSAL — `WPDataAccess/CSV_Files/WPDA_CSV_List_Table.php:229` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/CSV_Files/WPDA_CSV_List_Table.php
+++ b/WPDataAccess/CSV_Files/WPDA_CSV_List_Table.php
@@ -229 +229 @@
+// FIX: sanitize_file_name( basename( $row[0] ) ) + base-dir containment check
 unlink( WPDA::get_plugin_upload_dir() . $row[0]->csv_real_file_name ); // phpcs:ignore
```

### 🟢 PATH_TRAVERSAL — `WPDataAccess/CSV_Files/WPDA_CSV_List_Table.php:299` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/CSV_Files/WPDA_CSV_List_Table.php
+++ b/WPDataAccess/CSV_Files/WPDA_CSV_List_Table.php
@@ -299 +299 @@
+// FIX: sanitize_file_name( basename( $row[0] ) ) + base-dir containment check
 unlink( WPDA::get_plugin_upload_dir() . $row[0]->csv_real_file_name ); // phpcs:ignore
```

### 🟢 SQLI — `WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php:243` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $schema_name/$table_name)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php
+++ b/WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php
@@ -243 +243 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $columns )   /* never interpolate raw */
 $columns = $wpdadb->get_results($query, 'ARRAY_A');
```

### 🟢 SQLI — `WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php:247` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $schema_name/$table_name)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php
+++ b/WPDataAccess/Data_Dictionary/WPDA_Dictionary_Lists.php
@@ -247 +247 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $indexes_dbs )   /* never interpolate raw */
 $indexes_dbs = $wpdadb->get_results(
```

### 🟢 SQLI — `WPDataAccess/WPDA.php:1111` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $schema_name)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/WPDA.php
+++ b/WPDataAccess/WPDA.php
@@ -1111 +1111 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 $wpdadb->query(
```

### 🟢 SQLI — `WPDataAccess/WPDA.php:1120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $schema_name)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/WPDA.php
+++ b/WPDataAccess/WPDA.php
@@ -1120 +1120 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 $wpdadb->get_results();
```

### 🟢 XSS — `WPDataAccess/WPDA.php:1666` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $errmsg)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/WPDA.php
+++ b/WPDataAccess/WPDA.php
@@ -1666 +1666 @@
+// FIX: esc_html( $errmsg )   /* or esc_attr / wp_kses_post depending on context */
 error_log( print_r( $errmsg, true ) );
```

### 🟢 SQLI — `WPDataAccess/WPDA.php:1687` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $database/$query)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/WPDA.php
+++ b/WPDataAccess/WPDA.php
@@ -1687 +1687 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 $wpdadb->query(
```

### 🟢 SQLI — `WPDataAccess/WPDA.php:1696` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $database/$query)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/WPDA.php
+++ b/WPDataAccess/WPDA.php
@@ -1696 +1696 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdadb->get_results( "desc `{$table_name}`", 'ARRAY_A' );
```

### 🔵 PATH_TRAVERSAL — `WPDataAccess/API/WPDA_Actions.php:458` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches rename, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -458 +458 @@
+        // FIX: sanitize_file_name( basename( $msg ) ) + base-dir containment check
         $msg = $this->rename( $dbs, $from_tbl, $to_tbl );
```

### 🔵 DESERIALIZE — `WPDataAccess/API/WPDA_QB.php:208` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_QB.php
+++ b/WPDataAccess/API/WPDA_QB.php
@@ -208 +208 @@
+            // FIX: json_decode($query) OR unserialize($query, ['allowed_classes' => false])
             $query = maybe_unserialize( $qb->get_visual_query_global( $name ) );
```

### 🔵 DESERIALIZE — `WPDataAccess/API/WPDA_QB.php:347` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. 2 engines agree input reaches maybe_unserialize, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_QB.php
+++ b/WPDataAccess/API/WPDA_QB.php
@@ -347 +347 @@
+        // FIX: json_decode($visual) OR unserialize($visual, ['allowed_classes' => false])
         $visual = ( 'user' === $access_from ? $qb->get_visual_query( $from_name ) : maybe_unserialize( $qb->get_visual_query_global( $from_name ) ) );
```

### ⚪ PATH_TRAVERSAL — `WPDataAccess/API/WPDA_Actions.php:472` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -472 +472 @@
+    // FIX: sanitize_file_name( basename( $dbs ) ) + base-dir containment check
     private function rename( $dbs, $from_tbl, $to_tbl ) {
```

### ⚪ PATH_TRAVERSAL — `WPDataAccess/API/WPDA_Apps.php:2254` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Apps.php
+++ b/WPDataAccess/API/WPDA_Apps.php
@@ -2254 +2254 @@
+        // FIX: sanitize_file_name( basename( $copy ) ) + base-dir containment check
         $copy = WPDA_App_Model::copy( $app_id );
```

## Cross-verified false positives

### ⚫ SQLI — `WPDataAccess/Query_Builder/WPDA_Query_Builder.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Query_Builder/WPDA_Query_Builder.php
+++ b/WPDataAccess/Query_Builder/WPDA_Query_Builder.php
@@ -358 +358 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 $wpdadb->query( $sqlcmds[$i] );
```

### ⚫ SQLI — `WPDataAccess/Query_Builder/WPDA_Query_Builder.php:387` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Query_Builder/WPDA_Query_Builder.php
+++ b/WPDataAccess/Query_Builder/WPDA_Query_Builder.php
@@ -387 +387 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
 $wpdadb->query( $wpda_sqlquery );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Actions.php:199` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -199 +199 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
         $count = $wpdadb->get_results( $wpdadb->prepare( 'select count(*) from `%1s`', array($tbl) ), 'ARRAY_N' );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Actions.php:484` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -484 +484 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
         $wpdadb->query( $wpdadb->prepare( 'rename table `%1s` to `%1s`', array($from_tbl, $to_tbl) ) );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Actions.php:518` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -518 +518 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $sql_cmd )   /* never interpolate raw */
         $sql_cmd = $wpdadb_from->get_results( $wpdadb_from->prepare( 'show create table `%1s`', array($from_tbl) ), 'ARRAY_A' );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Actions.php:575` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -575 +575 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
                 $rows = $wpdadb_from->get_results( $wpdadb_from->prepare( 'select * from `%1s` limit %d offset %d', array($from_tbl, $buffer_size, $index * $buffer_size) ), 'ARRAY_A' );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Actions.php:654` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -654 +654 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
         $wpdadb->query( $wpdadb->prepare( 'truncate table `%1s`', array($tbl) ) );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Actions.php:672` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -672 +672 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
             $wpdadb->query( $wpdadb->prepare( 'drop view `%1s`', array($tbl) ) );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Actions.php:674` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -674 +674 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdadb )   /* never interpolate raw */
             $wpdadb->query( $wpdadb->prepare( 'drop table `%1s`', array($tbl) ) );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Actions.php:689` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -689 +689 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query( $wpdb->prepare( 'delete from `%1s` where wpda_schema_name = %s and wpda_table_name = %s ', array(WPDA::remove_backticks( WPDA_Table_Settings_Model::get_base_table_name() ), $dbs, $tbl) ) );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Actions.php:691` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -691 +691 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query( $wpdb->prepare( 'delete from `%1s` where media_schema_name = %s and media_table_name = %s ', array(WPDA::remove_backticks( WPDA_Media_Model::get_base_table_name() ), $dbs, $tbl) ) );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Actions.php:693` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Actions.php
+++ b/WPDataAccess/API/WPDA_Actions.php
@@ -693 +693 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
         $wpdb->query( $wpdb->prepare( 'delete from `%1s` where menu_schema_name = %s and menu_table_name = %s ', array(WPDA::remove_backticks( WPDA_User_Menus_Model::get_base_table_name() ), $dbs, $tbl) ) );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Apps.php:1353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Apps.php
+++ b/WPDataAccess/API/WPDA_Apps.php
@@ -1353 +1353 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
             $result = $wpdb->query( $wpdb->prepare( $sql, array($dbs_destination, $dbs_source) ) );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Apps.php:1372` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Apps.php
+++ b/WPDataAccess/API/WPDA_Apps.php
@@ -1372 +1372 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
             $result = $wpdb->query( $wpdb->prepare( $sql, array($dbs_source, $dbs_destination, $dbs_source) ) );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Table.php:1042` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Table.php
+++ b/WPDataAccess/API/WPDA_Table.php
@@ -1042 +1042 @@
+                        // FIX: $wpdb->prepare( "... WHERE col = %s", $countrows )   /* never interpolate raw */
                         $countrows = $wpdadb->get_results( $wpdadb->prepare( "\n\t\t\t\t\t\t\t\t\tselect table_rows as rowcount\n\t\t\t\t\t\t\t\t\t from  information_schema.tables\n\t\t\t\t\t\t\t\t\twhere  table_schema = %s\n\t\t\t\t\t\t\t\t\t  and  table_name = %s\n\t\t\t\t\t\t\t\t", [$wpdadb->dbname, $tbl] ), 'ARRAY_A' );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Table.php:1050` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Table.php
+++ b/WPDataAccess/API/WPDA_Table.php
@@ -1050 +1050 @@
+                            // FIX: $wpdb->prepare( "... WHERE col = %s", $countrows )   /* never interpolate raw */
                             $countrows = $wpdadb->get_results( $wpdadb->prepare( "\n\t\t\t\t\t\t\t\t\t\tselect count(1) as rowcount\n\t\t\t\t\t\t\t\t\t\tfrom `%1s`\n\t\t\t\t\t\t\t\t\t\t{$where}\n\t\t\t\t\t\t\t\t\t", array($tbl) ), 'ARRAY_A' );
```

### ⚫ SQLI — `WPDataAccess/API/WPDA_Table.php:1171` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/API/WPDA_Table.php
+++ b/WPDataAccess/API/WPDA_Table.php
@@ -1171 +1171 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $sql )   /* never interpolate raw */
                 $sql = $wpdadb->get_results( $wpdadb->prepare( 'show create table `%1s`', array($tbl) ), 'ARRAY_N' );
```

### ⚫ XSS — `WPDataAccess/Dashboard/WPDA_Dashboard.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Dashboard/WPDA_Dashboard.php
+++ b/WPDataAccess/Dashboard/WPDA_Dashboard.php
@@ -293 +293 @@
+            // FIX: esc_html( $_GET['page_iaction'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_attr( sanitize_text_field( $_GET['page_iaction'] ) );
```

### ⚫ XSS — `WPDataAccess/Data_Apps/WPDA_Container.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Data_Apps/WPDA_Container.php
+++ b/WPDataAccess/Data_Apps/WPDA_Container.php
@@ -98 +98 @@
+        // FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
         echo json_encode( $_POST, true );
```

### ⚫ XSS — `WPDataAccess/List_Table/WPDA_List_Table.php:1483` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/List_Table/WPDA_List_Table.php
+++ b/WPDataAccess/List_Table/WPDA_List_Table.php
@@ -1483 +1483 @@
+        // FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ( isset( $_REQUEST['orderby'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['orderby'] ) ) ) : '' );
```

### ⚫ XSS — `WPDataAccess/List_Table/WPDA_List_Table.php:1487` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/List_Table/WPDA_List_Table.php
+++ b/WPDataAccess/List_Table/WPDA_List_Table.php
@@ -1487 +1487 @@
+        // FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ( isset( $_REQUEST['order'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['order'] ) ) ) : '' );
```

### ⚫ XSS — `WPDataAccess/List_Table/WPDA_List_Table.php:1491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/List_Table/WPDA_List_Table.php
+++ b/WPDataAccess/List_Table/WPDA_List_Table.php
@@ -1491 +1491 @@
+        // FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ( isset( $_REQUEST['post_mime_type'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['post_mime_type'] ) ) ) : '' );
```

### ⚫ XSS — `WPDataAccess/List_Table/WPDA_List_Table.php:1495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/List_Table/WPDA_List_Table.php
+++ b/WPDataAccess/List_Table/WPDA_List_Table.php
@@ -1495 +1495 @@
+        // FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ( isset( $_REQUEST['detached'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['detached'] ) ) ) : '' );
```

### ⚫ XSS — `WPDataAccess/List_Table/WPDA_List_Table.php:1499` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/List_Table/WPDA_List_Table.php
+++ b/WPDataAccess/List_Table/WPDA_List_Table.php
@@ -1499 +1499 @@
+        // FIX: esc_html( $_REQUEST['wpda_main_db_schema'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ( isset( $_REQUEST['wpda_main_db_schema'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['wpda_main_db_schema'] ) ) ) : '' );
```

### ⚫ XSS — `WPDataAccess/List_Table/WPDA_List_Table.php:1503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/List_Table/WPDA_List_Table.php
+++ b/WPDataAccess/List_Table/WPDA_List_Table.php
@@ -1503 +1503 @@
+        // FIX: esc_html( $_REQUEST['wpda_main_favourites'] )   /* or esc_attr / wp_kses_post depending on context */
         echo ( isset( $_REQUEST['wpda_main_favourites'] ) ? esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['wpda_main_favourites'] ) ) ) : '' );
```

### ⚫ XSS — `WPDataAccess/List_Table/WPDA_List_Table.php:1525` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/List_Table/WPDA_List_Table.php
+++ b/WPDataAccess/List_Table/WPDA_List_Table.php
@@ -1525 +1525 @@
+                    // FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<input type="hidden" name="' . esc_attr( $key ) . '" value="' . esc_attr( $value ) . '"/>';
```

### ⚫ XSS — `WPDataAccess/List_Table/WPDA_List_Table_Menu.php:2070` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/List_Table/WPDA_List_Table_Menu.php
+++ b/WPDataAccess/List_Table/WPDA_List_Table_Menu.php
@@ -2070 +2070 @@
+        // FIX: esc_html( $passwd )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_attr( $passwd );
```

### ⚫ XSS — `WPDataAccess/Settings/WPDA_Settings_Plugin.php:543` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Settings/WPDA_Settings_Plugin.php
+++ b/WPDataAccess/Settings/WPDA_Settings_Plugin.php
@@ -543 +543 @@
+									// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 									<input type="hidden" name="remote_database_enabled[]" id="remote_database_enabled<?php echo esc_attr( $i ); ?>" value="<?php echo esc_attr( $enabled ); ?>">
```

### ⚫ XSS — `WPDataAccess/Settings/WPDA_Settings_SystemInfo.php:540` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Settings/WPDA_Settings_SystemInfo.php
+++ b/WPDataAccess/Settings/WPDA_Settings_SystemInfo.php
@@ -540 +540 @@
+									// FIX: esc_html( $_SERVER['HTTP_USER_AGENT'] )   /* or esc_attr / wp_kses_post depending on context */
 									<?php echo esc_attr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotValidated ?>
```

### ⚫ XSS — `WPDataAccess/Wordpress_Original/WP_List_Table.php:406` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Wordpress_Original/WP_List_Table.php
+++ b/WPDataAccess/Wordpress_Original/WP_List_Table.php
@@ -406 +406 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `WPDataAccess/Wordpress_Original/WP_List_Table.php:409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Wordpress_Original/WP_List_Table.php
+++ b/WPDataAccess/Wordpress_Original/WP_List_Table.php
@@ -409 +409 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `WPDataAccess/Wordpress_Original/WP_List_Table.php:412` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Wordpress_Original/WP_List_Table.php
+++ b/WPDataAccess/Wordpress_Original/WP_List_Table.php
@@ -412 +412 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `WPDataAccess/Wordpress_Original/WP_List_Table.php:415` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/WPDataAccess/Wordpress_Original/WP_List_Table.php
+++ b/WPDataAccess/Wordpress_Original/WP_List_Table.php
@@ -415 +415 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          wp-data-access
Version:         5.5.77
Finding:         sqli via wpdb->get_results
Status:          likely_true_positive
Candidates:      36  FalsePositives(x-verified): 33
Root Cause:      $sql_cmd = $wpdadb->get_results( "SHOW CREATE TABLE `{$table_name}`", 'ARRAY_N' 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
