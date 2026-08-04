# Vulnerability Scan Report — `teachpress` v9.0.13

- Generated: 2026-08-04 02:04:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1f36eba6bf6c97fb26b98dce195ffdcb19f7f09ca60082cc662720d305e245ad`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 20 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `admin/settings.php:404` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches add_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -404 +404 @@
+                    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
                     TP_Options::add_option($_POST['new_' . $field->variable], $_POST['new_' . $field->variable], $field->variable);
```

### 🟡 XSS — `admin/add-publication.php:157` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/add-publication.php
+++ b/admin/add-publication.php
@@ -157 +157 @@
+// FIX: esc_html( $pub_data["title"] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="text" name="tp_post_title" size="30" title="' . esc_html__('Title','teachpress') . '" tabindex="1" value="' . stripslashes($pub_data["title"]) . '" id="title" placeholder="' . esc_html__('Title','teachpress') . '" autocomplete="off" />';
```

### 🟡 XSS — `core/feeds.php:26` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/core/feeds.php
+++ b/core/feeds.php
@@ -26 +26 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo '<channel>
```

### 🟢 XSS — `admin/add-publication.php:358` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $pub_data/$pub_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/add-publication.php
+++ b/admin/add-publication.php
@@ -358 +358 @@
+// FIX: esc_html( $pub_data["type"] )   /* or esc_attr / wp_kses_post depending on context */
 echo get_tp_publication_type_options ($pub_data["type"], $mode = 'sng');
```

### 🟢 XSS — `admin/add-publication.php:377` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $pub_data/$pub_id)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/add-publication.php
+++ b/admin/add-publication.php
@@ -377 +377 @@
+// FIX: esc_html( $pub_data["award"] )   /* or esc_attr / wp_kses_post depending on context */
 echo get_tp_award_options ($pub_data["award"]);
```

### 🟢 LFI — `admin/import-publications.php:128` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $post)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/import-publications.php
+++ b/admin/import-publications.php
@@ -128 +128 @@
+// FIX: use an allowlist; validate_file($bibtex) and restrict to a known base dir
 $bibtex =  file_get_contents ( $file_name );
```

### 🟢 LFI — `admin/import-publications.php:178` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $post)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/import-publications.php
+++ b/admin/import-publications.php
@@ -178 +178 @@
+// FIX: use an allowlist; validate_file($entries) and restrict to a known base dir
 $entries = TP_Publications::get_publications( array( 'include' => $tp_entries, 'output_type' => ARRAY_A ) );
```

### 🟢 XSS — `core/admin.php:265` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $match)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/admin.php
+++ b/core/admin.php
@@ -265 +265 @@
+// FIX: esc_html( $r )   /* or esc_attr / wp_kses_post depending on context */
 echo $r;
```

### 🟢 RCE — `core/admin.php:703` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $file)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/admin.php
+++ b/core/admin.php
@@ -703 +703 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $upload_error_handler ) + allowlist
 return call_user_func( $upload_error_handler, $file, $upload_error_strings[ $file['error'] ] );
```

### 🟢 RCE — `core/admin.php:709` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $file)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/admin.php
+++ b/core/admin.php
@@ -709 +709 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $upload_error_handler ) + allowlist
 return call_user_func($upload_error_handler, $file, $error_msg);
```

### 🟢 RCE — `core/admin.php:714` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $file)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/admin.php
+++ b/core/admin.php
@@ -714 +714 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $upload_error_handler ) + allowlist
 return call_user_func($upload_error_handler, $file, esc_html__( 'Specified file failed upload test.' ));
```

### 🟢 RCE — `core/admin.php:728` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $file)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/admin.php
+++ b/core/admin.php
@@ -728 +728 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $upload_error_handler ) + allowlist
 return call_user_func($upload_error_handler, $file, esc_html__( 'Sorry, this file type is not permitted for security reasons.' ));
```

### 🟢 RCE — `core/admin.php:748` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $file)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/core/admin.php
+++ b/core/admin.php
@@ -748 +748 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $upload_error_handler ) + allowlist
 return call_user_func($upload_error_handler, $file, $uploads['error'] );
```

### 🟢 FILE_UPLOAD — `core/admin.php:755` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/core/admin.php
+++ b/core/admin.php
@@ -755 +755 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( false === @ move_uploaded_file( $file['tmp_name'], $new_file ) ) {
```

### 🟢 OPTIONS_WRITE — `core/class-db-helpers.php:201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `add_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $column)]: taint reaches add_option

**Suggested fix (diff):**

```diff
--- a/core/class-db-helpers.php
+++ b/core/class-db-helpers.php
@@ -201 +201 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 TP_Options::add_option($column, $value, $table);
```

### 🟢 XSS — `core/class-html.php:22` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $text)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/class-html.php
+++ b/core/class-html.php
@@ -22 +22 @@
+// FIX: esc_html( $text )   /* or esc_attr / wp_kses_post depending on context */
 echo $text . PHP_EOL;
```

### 🟢 HEADER_INJECTION — `core/feeds.php:129` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/feeds.php
+++ b/core/feeds.php
@@ -129 +129 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header("Content-Disposition: attachment; filename=" . $filename . ".bib");
```

### 🟢 HEADER_INJECTION — `core/feeds.php:145` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/feeds.php
+++ b/core/feeds.php
@@ -145 +145 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header("Content-Disposition: attachment; filename=" . $filename . ".xls");
```

### 🟢 HEADER_INJECTION — `core/feeds.php:151` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/feeds.php
+++ b/core/feeds.php
@@ -151 +151 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header("Content-Disposition: attachment; filename=" . $filename . ".csv");
```

### 🟢 HEADER_INJECTION — `core/feeds.php:161` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/feeds.php
+++ b/core/feeds.php
@@ -161 +161 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header("Content-Disposition: attachment; filename=" . $filename . ".bib");
```

### 🟢 XSS — `core/feeds.php:163` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/core/feeds.php
+++ b/core/feeds.php
@@ -163 +163 @@
+// FIX: esc_html( $encoding )   /* or esc_attr / wp_kses_post depending on context */
 echo '% Encoding: ' . $encoding . chr(13) . chr(10) . chr(13) . chr(10);
```

### 🟢 HEADER_INJECTION — `core/feeds.php:173` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/feeds.php
+++ b/core/feeds.php
@@ -173 +173 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header("Content-Disposition: attachment; filename=" . $filename . ".txt");
```

### 🟢 HEADER_INJECTION — `core/feeds.php:178` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/core/feeds.php
+++ b/core/feeds.php
@@ -178 +178 @@
+// FIX: strip CR/LF and sanitize before header( $filename )
 header("Content-Disposition: attachment; filename=" . $filename . ".rtf");
```

### 🔵 XSS — `admin/import-publications.php:521` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/import-publications.php
+++ b/admin/import-publications.php
@@ -521 +521 @@
+                    // FIX: esc_html( $row['id'] )   /* or esc_attr / wp_kses_post depending on context */
                     if ( $row['id'] == $checkbox[$i] ) { echo 'checked="checked"';}
```

### 🔵 OPTIONS_WRITE — `admin/settings.php:70` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -70 +70 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             TP_Options::delete_option($_GET['delete']);
```

### 🔵 OPTIONS_WRITE — `admin/settings.php:759` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches delete_option, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/settings.php
+++ b/admin/settings.php
@@ -759 +759 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             TP_Options::delete_option($_GET['delete_field_ok']);
```

### ⚪ XSS — `core/feeds.php:109` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/core/feeds.php
+++ b/core/feeds.php
@@ -109 +109 @@
+            // FIX: esc_html( $row )   /* or esc_attr / wp_kses_post depending on context */
             echo TP_Bibtex::get_single_publication_bibtex($row, $tags, $convert_bibtex);
```

## Cross-verified false positives

### ⚫ XSS — `admin/add-publication.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/add-publication.php
+++ b/admin/add-publication.php
@@ -97 +97 @@
+    // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
     echo '<form name="form1" method="post" action="' . esc_url($_SERVER['REQUEST_URI']) . '" id="form1">';
```

### ⚫ XSS — `admin/class-authors-page.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-authors-page.php
+++ b/admin/class-authors-page.php
@@ -109 +109 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<form id="form1" name="form1" method="get" action="' . esc_url($_SERVER['REQUEST_URI']) . '">';
```

### ⚫ XSS — `admin/class-tags-page.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-tags-page.php
+++ b/admin/class-tags-page.php
@@ -13 +13 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<form id="form1" name="form1" method="get" action="' . esc_url($_SERVER['REQUEST_URI']) . '">';
```

### ⚫ XSS — `admin/import-publications.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/import-publications.php
+++ b/admin/import-publications.php
@@ -191 +191 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         <form id="tp_file" name="tp_file" action="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>" enctype="multipart/form-data" method="post">
```

### ⚫ XSS — `admin/import-publications.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/import-publications.php
+++ b/admin/import-publications.php
@@ -328 +328 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<form id="import_publications" name="import_publications" method="post" action="' . esc_url($_SERVER['REQUEST_URI']) . '">';
```

### ⚫ XSS — `admin/publication-sources.php:115` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/publication-sources.php
+++ b/admin/publication-sources.php
@@ -115 +115 @@
+                  // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
                   action="<?php echo esc_url($_SERVER['REQUEST_URI']); ?>" enctype="multipart/form-data" method="post">
```

### ⚫ XSS — `core/admin.php:631` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin.php
+++ b/core/admin.php
@@ -631 +631 @@
+        // FIX: esc_html( $status['error'] )   /* or esc_attr / wp_kses_post depending on context */
         echo esc_html($status['error']);
```

---

```
======================================
Round Summary

Target:          teachpress
Version:         9.0.13
Finding:         options_write via add_option
Status:          likely_true_positive
Candidates:      27  FalsePositives(x-verified): 7
Root Cause:      TP_Options::add_option($_POST['new_' . $field->variable], $_POST['new_' . $field
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
