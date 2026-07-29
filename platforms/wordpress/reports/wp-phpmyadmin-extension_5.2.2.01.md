# Vulnerability Scan Report — `wp-phpmyadmin-extension` v5.2.2.01

- Generated: 2026-07-29 14:12:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `18f2d0f43cdb26dc49a3abe7e62beedf40e1ac1ac7b5560844458ee3ecb6e276`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 22 |
| 🟡 likely_true_positive_semgrep | 28 |
| 🟢 likely_true_positive_dataflow | 14 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 12 |
| ⚫ likely_false_positive | 22 |

## Findings (candidates / confirmed)

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Database/Structure/AddPrefixTableController.php:53` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Database/Structure/AddPrefixTableController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Database/Structure/AddPrefixTableController.php
@@ -53 +53 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($aQuery);
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Database/Structure/EmptyTableController.php:96` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Database/Structure/EmptyTableController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Database/Structure/EmptyTableController.php
@@ -96 +96 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($aQuery);
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Database/Structure/ReplacePrefixController.php:65` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Database/Structure/ReplacePrefixController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Database/Structure/ReplacePrefixController.php
@@ -65 +65 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($aQuery);
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Import/ImportController.php:537` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Import/ImportController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Import/ImportController.php
@@ -537 +537 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
             $this->dbi->query('SET NAMES \'' . $charset_of_file . '\'');
```

### 🟠 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php:85` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php
@@ -85 +85 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟠 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/Table/GetFieldController.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/GetFieldController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/GetFieldController.php
@@ -101 +101 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo $result;
```

### 🟠 PATH_TRAVERSAL — `lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php:184` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches rename with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php
@@ -184 +184 @@
+                // FIX: sanitize_file_name( basename( $pma_table ) ) + base-dir containment check
                 if ($pma_table->rename($_POST['new_name'])) {
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Table/SearchController.php:222` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/SearchController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/SearchController.php
@@ -222 +222 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $this->dbi->query($row_info_query . ';');
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Table/Structure/SaveController.php:210` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/Structure/SaveController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/Structure/SaveController.php
@@ -210 +210 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($secondary_query);
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Table/ZoomSearchController.php:283` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/ZoomSearchController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/ZoomSearchController.php
@@ -283 +283 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $this->dbi->query($row_info_query . ';');
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Table/ZoomSearchController.php:344` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/ZoomSearchController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/ZoomSearchController.php
@@ -344 +344 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
         $result = $this->dbi->query($sql_query . ';');
```

### 🟠 PATH_TRAVERSAL — `lib/phpMyAdmin/libraries/classes/Controllers/View/OperationsController.php:65` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches rename with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches rename

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/View/OperationsController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/View/OperationsController.php
@@ -65 +65 @@
+                // FIX: sanitize_file_name( basename( $tableObject ) ) + base-dir containment check
                 if ($tableObject->rename($_POST['new_name'])) {
```

### 🟠 XSS — `lib/phpMyAdmin/libraries/classes/Database/Routines.php:145` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Database/Routines.php
+++ b/lib/phpMyAdmin/libraries/classes/Database/Routines.php
@@ -145 +145 @@
+// FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
 echo "\n\n<h2>" . $title . "</h2>\n\n" . $editor;
```

### 🟠 XSS — `lib/phpMyAdmin/libraries/classes/Database/Routines.php:1264` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Database/Routines.php
+++ b/lib/phpMyAdmin/libraries/classes/Database/Routines.php
@@ -1264 +1264 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 echo $message->getDisplay() , $output;
```

### 🟠 XSS — `lib/phpMyAdmin/libraries/classes/Database/Routines.php:1303` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Database/Routines.php
+++ b/lib/phpMyAdmin/libraries/classes/Database/Routines.php
@@ -1303 +1303 @@
+// FIX: esc_html( $form )   /* or esc_attr / wp_kses_post depending on context */
 echo $form;
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Table.php:1166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Table.php
+++ b/lib/phpMyAdmin/libraries/classes/Table.php
@@ -1166 +1166 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $dbi )   /* never interpolate raw */
 $dbi->query($sqlStructure);
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Table.php:1202` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Table.php
+++ b/lib/phpMyAdmin/libraries/classes/Table.php
@@ -1202 +1202 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $dbi )   /* never interpolate raw */
 $dbi->query($GLOBALS['sql_constraints_query']);
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Table.php:1243` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Table.php
+++ b/lib/phpMyAdmin/libraries/classes/Table.php
@@ -1243 +1243 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $dbi )   /* never interpolate raw */
 $dbi->query($sqlIndex);
```

### 🟠 SQLI — `lib/phpMyAdmin/libraries/classes/Util.php:2360` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [interprocedural (param $db)]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Util.php
+++ b/lib/phpMyAdmin/libraries/classes/Util.php
@@ -2360 +2360 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $dbInfoResult )   /* never interpolate raw */
 $dbInfoResult = $dbi->query('SHOW FULL TABLES FROM ' . self::backquote($db) . $tblGroupSql);
```

### 🟠 HEADER_INJECTION — `library.php:104` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -104 +104 @@
+		// FIX: strip CR/LF and sanitize before header( $this )
 		if(!$this->is_https) { header("Location: https://" . $this->domainReal . $_SERVER["REQUEST_URI"], true, 301); exit; }
```

### 🟠 OPEN_REDIRECT — `library.php:3804` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -3804 +3804 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 			header('Location: ' . $redirect);
```

### 🟠 HEADER_INJECTION — `library.php:3804` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -3804 +3804 @@
+			// FIX: strip CR/LF and sanitize before header( $redirect )
 			header('Location: ' . $redirect);
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/Database/CentralColumnsController.php:41` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Database/CentralColumnsController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Database/CentralColumnsController.php
@@ -41 +41 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->editSave([
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Database/Operations/CollationController.php:64` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Database/Operations/CollationController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Database/Operations/CollationController.php
@@ -64 +64 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($sql_query);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Database/Operations/CollationController.php:85` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Database/Operations/CollationController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Database/Operations/CollationController.php
@@ -85 +85 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($sql_query);
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/Database/TrackingController.php:106` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Database/TrackingController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Database/TrackingController.php
@@ -106 +106 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->template->render('create_tracking_version', [
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/Preferences/ManageController.php:175` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Preferences/ManageController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Preferences/ManageController.php
@@ -175 +175 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->template->render('preferences/header', [
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/Preferences/ManageController.php:181` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Preferences/ManageController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Preferences/ManageController.php
@@ -181 +181 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->template->render('preferences/manage/error', [
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/Preferences/ManageController.php:255` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Preferences/ManageController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Preferences/ManageController.php
@@ -255 +255 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->template->render('preferences/header', [
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/Preferences/TwoFactorController.php:35` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Preferences/TwoFactorController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Preferences/TwoFactorController.php
@@ -35 +35 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->template->render('preferences/header', [
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/Preferences/TwoFactorController.php:56` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Preferences/TwoFactorController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Preferences/TwoFactorController.php
@@ -56 +56 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->template->render('preferences/two_factor/configure', [
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Server/BinlogController.php:70` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Server/BinlogController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Server/BinlogController.php
@@ -70 +70 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $this->dbi->query($sqlQuery);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Server/Databases/DestroyController.php:90` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Server/Databases/DestroyController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Server/Databases/DestroyController.php
@@ -90 +90 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($aQuery);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Table/DeleteRowsController.php:68` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/DeleteRowsController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/DeleteRowsController.php
@@ -68 +68 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($query);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php:243` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php
@@ -243 +243 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = (bool) $this->dbi->query($sql_query);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php:275` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php
@@ -275 +275 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $this->dbi->query($sql_query);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php:287` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/OperationsController.php
@@ -287 +287 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $this->dbi->query($sql_query);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Table/RelationController.php:325` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/RelationController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/RelationController.php
@@ -325 +325 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $tables_rs )   /* never interpolate raw */
 $tables_rs = $this->dbi->query($query);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Controllers/Table/RelationController.php:337` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/Table/RelationController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/Table/RelationController.php
@@ -337 +337 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $tables_rs )   /* never interpolate raw */
 $tables_rs = $this->dbi->query($query);
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/View/CreateController.php:266` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/View/CreateController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/View/CreateController.php
@@ -266 +266 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->template->render('view_create', [
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Database/Routines.php:384` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Database/Routines.php
+++ b/lib/phpMyAdmin/libraries/classes/Database/Routines.php
@@ -384 +384 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($adjustProcPrivilege);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Operations.php:110` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Operations.php
+++ b/lib/phpMyAdmin/libraries/classes/Operations.php
@@ -110 +110 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($local_query);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Operations.php:151` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Operations.php
+++ b/lib/phpMyAdmin/libraries/classes/Operations.php
@@ -151 +151 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($drop_query);
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/Plugins/Auth/AuthenticationCookie.php:172` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Plugins/Auth/AuthenticationCookie.php
+++ b/lib/phpMyAdmin/libraries/classes/Plugins/Auth/AuthenticationCookie.php
@@ -172 +172 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 echo $this->template->render('login/form', [
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Server/Privileges.php:1649` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Server/Privileges.php
+++ b/lib/phpMyAdmin/libraries/classes/Server/Privileges.php
@@ -1649 +1649 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 $res = $this->dbi->query($sqlQuery);
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Server/Privileges.php:3205` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Server/Privileges.php
+++ b/lib/phpMyAdmin/libraries/classes/Server/Privileges.php
@@ -3205 +3205 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $res2 )   /* never interpolate raw */
 $res2 = $this->dbi->query(
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Server/Privileges.php:3296` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Server/Privileges.php
+++ b/lib/phpMyAdmin/libraries/classes/Server/Privileges.php
@@ -3296 +3296 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 $res = $this->dbi->query('SELECT * FROM `mysql`.`db`' . $userHostCondition);
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/Setup/FormProcessing.php:75` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Setup/FormProcessing.php
+++ b/lib/phpMyAdmin/libraries/classes/Setup/FormProcessing.php
@@ -75 +75 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo $template->render('setup/error', [
```

### 🟡 SQLI — `lib/phpMyAdmin/libraries/classes/Table/Indexes.php:81` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Table/Indexes.php
+++ b/lib/phpMyAdmin/libraries/classes/Table/Indexes.php
@@ -81 +81 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->dbi->query($sql_query);
```

### 🟡 XSS — `lib/phpMyAdmin/libraries/classes/UrlRedirector.php:50` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/UrlRedirector.php
+++ b/lib/phpMyAdmin/libraries/classes/UrlRedirector.php
@@ -50 +50 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo $template->render('javascript/redirect', [
```

### 🟢 XSS — `default_common_inc_code.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/default_common_inc_code.php
+++ b/default_common_inc_code.php
@@ -51 +51 @@
+// FIX: esc_html( $notice )   /* or esc_attr / wp_kses_post depending on context */
 exit($notice ."<br/> Go back and click <b>Enter phpMyAdmin</b> button again. If you still experience issue, try to open a ticket at <a href=\"https://wordpress.org/support/plugin/wp-phpmyadmin-extension/\">Support pages</a> and provide some details.");
```

### 🟢 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php:48` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php
@@ -48 +48 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟢 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php:57` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php
@@ -57 +57 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟢 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php
@@ -70 +70 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟢 XSS — `lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php:77` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php
+++ b/lib/phpMyAdmin/libraries/classes/Controllers/NormalizationController.php
@@ -77 +77 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

### 🟢 XSS — `lib/phpMyAdmin/libraries/classes/Core.php:362` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $uri)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Core.php
+++ b/lib/phpMyAdmin/libraries/classes/Core.php
@@ -362 +362 @@
+// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 echo $template->render('header_location', ['uri' => $uri]);
```

### 🟢 HEADER_INJECTION — `lib/phpMyAdmin/libraries/classes/Core.php:389` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $uri)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Core.php
+++ b/lib/phpMyAdmin/libraries/classes/Core.php
@@ -389 +389 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Refresh: 0; ' . $uri);
```

### 🟢 OPEN_REDIRECT — `lib/phpMyAdmin/libraries/classes/Core.php:394` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $uri)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Core.php
+++ b/lib/phpMyAdmin/libraries/classes/Core.php
@@ -394 +394 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $response, home_url() ) )
 $response->header('Location: ' . $uri);
```

### 🟢 HEADER_INJECTION — `lib/phpMyAdmin/libraries/classes/Core.php:394` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $uri)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Core.php
+++ b/lib/phpMyAdmin/libraries/classes/Core.php
@@ -394 +394 @@
+// FIX: strip CR/LF and sanitize before header( $response )
 $response->header('Location: ' . $uri);
```

### 🟢 DESERIALIZE — `lib/phpMyAdmin/libraries/classes/Core.php:961` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $data)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Core.php
+++ b/lib/phpMyAdmin/libraries/classes/Core.php
@@ -961 +961 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 return unserialize($data);
```

### 🟢 XSS — `lib/phpMyAdmin/libraries/classes/Html/Generator.php:671` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message/$sqlQuery)]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Html/Generator.php
+++ b/lib/phpMyAdmin/libraries/classes/Html/Generator.php
@@ -671 +671 @@
+// FIX: esc_html( $retval )   /* or esc_attr / wp_kses_post depending on context */
 $retval .= '<div class="tools d-print-none">';
```

### 🟢 HEADER_INJECTION — `lib/phpMyAdmin/libraries/classes/ResponseRenderer.php:433` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $text)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/ResponseRenderer.php
+++ b/lib/phpMyAdmin/libraries/classes/ResponseRenderer.php
@@ -433 +433 @@
+// FIX: strip CR/LF and sanitize before header( $text )
 \header($text);
```

### 🟢 SQLI — `lib/phpMyAdmin/libraries/classes/Table.php:1128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Table.php
+++ b/lib/phpMyAdmin/libraries/classes/Table.php
@@ -1128 +1128 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $dbi )   /* never interpolate raw */
 $dbi->query($dropQuery);
```

### 🟢 SQLI — `lib/phpMyAdmin/libraries/classes/Table.php:1273` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Table.php
+++ b/lib/phpMyAdmin/libraries/classes/Table.php
@@ -1273 +1273 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $dbi )   /* never interpolate raw */
 $dbi->query($GLOBALS['sql_auto_increments']);
```

### 🔵 XSS — `library_wp.php:417` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/library_wp.php
+++ b/library_wp.php
@@ -417 +417 @@
+		// FIX: esc_html( $_POST[$name] )   /* or esc_attr / wp_kses_post depending on context */
 		return ( wp_verify_nonce($_POST[$name], $action_name)  ?  true : die("not allowed, refresh page!") );
```

### ⚪ LFI — `index.php:197` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -197 +197 @@
+                            // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                             $content = file_get_contents($this->path_to_def_config);
```

### ⚪ LFI — `index.php:201` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -201 +201 @@
+                            // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                             $content = str_replace('___DBARRAY___',                '[file_get_contents(__DIR__."/_session_temp_db_name_".$_SERVER["HTTP_HOST"].".php")]',    $content);   //DB_NAME //$_COOKIE["pma_DB_NAME"]
```

### ⚪ PATH_TRAVERSAL — `index.php:244` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -244 +244 @@
+                            // FIX: sanitize_file_name( basename( $this ) ) + base-dir containment check
                             $this->file_put_contents($this->path_to_pma_config, $content);
```

### ⚪ PATH_TRAVERSAL — `index.php:692` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -692 +692 @@
+    // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
     public function file_put_contents($path, $content, $third = null)
```

### ⚪ PATH_TRAVERSAL — `index.php:699` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -699 +699 @@
+            // FIX: sanitize_file_name( basename( $path ) ) + base-dir containment check
             return file_put_contents($path, $content, ($third==null ? LOCK_EX : $third | LOCK_EX) );
```

### ⚪ HEADER_INJECTION — `lib/phpMyAdmin/libraries/classes/Core.php:419` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Core.php
+++ b/lib/phpMyAdmin/libraries/classes/Core.php
@@ -419 +419 @@
+            // FIX: strip CR/LF and sanitize before header( $name )
             header(sprintf('%s: %s', $name, $value));
```

### ⚪ HEADER_INJECTION — `lib/phpMyAdmin/libraries/classes/Core.php:435` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Core.php
+++ b/lib/phpMyAdmin/libraries/classes/Core.php
@@ -435 +435 @@
+            // FIX: strip CR/LF and sanitize before header( $name )
             header(sprintf('%s: %s', $name, $value));
```

### ⚪ HEADER_INJECTION — `lib/phpMyAdmin/libraries/classes/Core.php:524` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/Core.php
+++ b/lib/phpMyAdmin/libraries/classes/Core.php
@@ -524 +524 @@
+            // FIX: strip CR/LF and sanitize before header( $name )
             header(sprintf('%s: %s', $name, $value));
```

### ⚪ LFI — `lib/phpMyAdmin/libraries/classes/File.php:516` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/lib/phpMyAdmin/libraries/classes/File.php
+++ b/lib/phpMyAdmin/libraries/classes/File.php
@@ -516 +516 @@
+        // FIX: use an allowlist; validate_file($file) and restrict to a known base dir
         $file = fopen((string) $this->getName(), 'rb');
```

### ⚪ XSS — `library.php:3722` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -3722 +3722 @@
+	// FIX: esc_html( $array )   /* or esc_attr / wp_kses_post depending on context */
 	public function die_if_array_key($array, $key){ if (array_key_exists($key, $array)) exit($array[$key]); }
```

### ⚪ OPEN_REDIRECT — `library.php:3795` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -3795 +3795 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 			header('Location: ' . $redirect);
```

### ⚪ HEADER_INJECTION — `library.php:3795` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -3795 +3795 @@
+			// FIX: strip CR/LF and sanitize before header( $redirect )
 			header('Location: ' . $redirect);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `library.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -104 +104 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 		if(!$this->is_https) { header("Location: https://" . $this->domainReal . $_SERVER["REQUEST_URI"], true, 301); exit; }
```

### ⚫ HEADER_INJECTION — `library.php:2270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -2270 +2270 @@
+	// FIX: strip CR/LF and sanitize before header( $name )
 	public function cookie_setOnceExecution($name){ if (empty($_COOKIE[$name])) { setcookie($name, time(), time()+ 999999,  $this->constant('homeFOLD','/') ); return true; } return false; }
```

### ⚫ XSS — `library.php:2299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -2299 +2299 @@
+	// FIX: esc_html( $_COOKIE[site_visitor_default_cookiee()] )   /* or esc_attr / wp_kses_post depending on context */
 	public function die_if_not_this_site_youtube(){if (!isset($_COOKIE[site_visitor_default_cookiee()])) {  die('noauth_6453'); } }
```

### ⚫ HEADER_INJECTION — `library.php:2315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -2315 +2315 @@
-		if ( $password == $this->Post('passwk') ) { setcookie($rnd_ext, $password,  time()+1111111,  $this->homeFOLD); header("location:".$_SERVER['REQUEST_URI']);exit; } 
+		// FIX: strip CR/LF and sanitize before header( $password )
+		if ( $password == $this->Post('passwk') ) { setcookie($rnd_ext, $password,  time()+1111111,  $this->homeFOLD); header("location:".$_SERVER['REQUEST_URI']);exit; }
```

### ⚫ XSS — `library.php:2898` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -2898 +2898 @@
+		// FIX: esc_html( $_COOKIE['ytdow___'] )   /* or esc_attr / wp_kses_post depending on context */
 		if (empty($_COOKIE['ytdow___']) || $_COOKIE['ytdow___'] > time()*3 + 43200 ) {die('incorrect_download_<b>123</b>.<script type="text/javascript">top.window.location = "http://'.$_SERVER['HTTP_HOST'].'";</script>');}
```

### ⚫ XSS — `library.php:2903` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches die/exit with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -2903 +2903 @@
+		// FIX: esc_html( $echo )   /* or esc_attr / wp_kses_post depending on context */
 		if($echo) { exit($str); }  else { return $str; }
```

### ⚫ HEADER_INJECTION — `library.php:2909` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -2909 +2909 @@
+		// FIX: strip CR/LF and sanitize before header( $url )
 		header("location: ". ( $url ?: $_SERVER['REQUEST_URI'] ), true, $code); exit;
```

### ⚫ LFI — `library.php:4304` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -4304 +4304 @@
+			// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 			$input = file_get_contents('php://input');
```

### ⚫ HEADER_INJECTION — `library.php:2284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -2284 +2284 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 setcookie ( $name , $val , time()+$time_length, $path, $domain = $domain ,  $only_on_https = FALSE,  $httponly  );
```

### ⚫ HEADER_INJECTION — `library.php:2315` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -2315 +2315 @@
-		if ( $password == $this->Post('passwk') ) { setcookie($rnd_ext, $password,  time()+1111111,  $this->homeFOLD); header("location:".$_SERVER['REQUEST_URI']);exit; } 
+		// FIX: strip CR/LF and sanitize before header( $password )
+		if ( $password == $this->Post('passwk') ) { setcookie($rnd_ext, $password,  time()+1111111,  $this->homeFOLD); header("location:".$_SERVER['REQUEST_URI']);exit; }
```

### ⚫ SSRF — `library.php:3066` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -3066 +3066 @@
+				// FIX: wp_http_validate_url( $out ) + host allowlist before the request
 				$out= wp_remote_get($url, $request_options );
```

### ⚫ SSRF — `library.php:3072` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -3072 +3072 @@
+				// FIX: wp_http_validate_url( $out ) + host allowlist before the request
 				$out= wp_remote_post($url, $args );
```

### ⚫ XSS — `library_wp.php:655` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library_wp.php
+++ b/library_wp.php
@@ -655 +655 @@
+		// FIX: esc_html( $array['description'] )   /* or esc_attr / wp_kses_post depending on context */
 		<h3><?php echo $array['description'];?></h3>
```

### ⚫ XSS — `library_wp.php:660` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library_wp.php
+++ b/library_wp.php
@@ -660 +660 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<?php echo $this->shortcode_example_string($array, false,false, array_key_exists('ended', $array) );?>
```

### ⚫ SQLI — `library_wp.php:1063` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/library_wp.php
+++ b/library_wp.php
@@ -1063 +1063 @@
-			$result= $wpdb->query( $sql);  // CHARACTER SET utf8 
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
+			$result= $wpdb->query( $sql);  // CHARACTER SET utf8
```

### ⚫ XSS — `library.php:2316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -2316 +2316 @@
+		// FIX: esc_html( $_COOKIE[$rnd_ext] )   /* or esc_attr / wp_kses_post depending on context */
 		elseif (!isset($_COOKIE[$rnd_ext]) || $_COOKIE[$rnd_ext]!=$password ){ echo '<div style="display:flex; justify-content:center;"><form action="" method="post">  <b>'. $this->sanitize_text($hint).'</b>:<input name="passwk" value="">  <input type="submit" value="Enter"></form></dvi>';exit;}
```

### ⚫ XSS — `library.php:4245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -4245 +4245 @@
+							// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<link rel="stylesheet" href="'. $this::sanitize_url($url).'" type="text/css" media="all" />';
```

### ⚫ XSS — `library.php:4247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -4247 +4247 @@
+							// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 							echo '<script src="'.$this::sanitize_url($url).'"></script>';
```

### ⚫ XSS — `library.php:4602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library.php
+++ b/library.php
@@ -4602 +4602 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		<form action="<?php echo $this::sanitize_url($url);?>" method="POST">
```

### ⚫ XSS — `library_wp.php:442` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library_wp.php
+++ b/library_wp.php
@@ -442 +442 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo $this->license_status( sanitize_text_field($_POST['PRO_check_key']), "activate");
```

### ⚫ XSS — `library_wp.php:2754` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library_wp.php
+++ b/library_wp.php
@@ -2754 +2754 @@
-									echo '<tr class="headerRow">'; for($i=0; $i<$column_count; $i++) {$val = sanitize_text_field($keys[$i]); echo "<th class='row_{$val}'>$val</th>";} echo '</tr>'; 
+									// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
+									echo '<tr class="headerRow">'; for($i=0; $i<$column_count; $i++) {$val = sanitize_text_field($keys[$i]); echo "<th class='row_{$val}'>$val</th>";} echo '</tr>';
```

### ⚫ XSS — `library_wp.php:2769` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/library_wp.php
+++ b/library_wp.php
@@ -2769 +2769 @@
+											// FIX: esc_html( $val )   /* or esc_attr / wp_kses_post depending on context */
 											echo '<td class="row_'.$val.'"><pre>'. htmlentities($out).'</pre></td>';
```

---

```
======================================
Round Summary

Target:          wp-phpmyadmin-extension
Version:         5.2.2.01
Finding:         sqli via wpdb->query
Status:          likely_true_positive
Candidates:      77  FalsePositives(x-verified): 22
Root Cause:      $this->dbi->query($aQuery);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
