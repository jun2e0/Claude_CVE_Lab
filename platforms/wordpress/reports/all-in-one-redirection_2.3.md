# Vulnerability Scan Report — `all-in-one-redirection` v2.3

- Generated: 2026-12-09 10:44:46Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2143b2dc61ef2a9a3e94e61fd1f44489e0036794f17009710233bc6feb455bf8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 LFI — `admin/partials/class-all-in-one-redirection-admin-display.php:1107` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-all-in-one-redirection-admin-display.php
+++ b/admin/partials/class-all-in-one-redirection-admin-display.php
@@ -1107 +1107 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 if(( $handle = fopen( $import_csv_file, 'r' ) ) !== false ){
```

### 🟢 PATH_TRAVERSAL — `admin/partials/class-all-in-one-redirection-admin-display.php:1231` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-all-in-one-redirection-admin-display.php
+++ b/admin/partials/class-all-in-one-redirection-admin-display.php
@@ -1231 +1231 @@
+// FIX: sanitize_file_name( basename( $import_csv_file ) ) + base-dir containment check
 unlink($import_csv_file);
```

### 🟢 FILE_DELETE — `admin/partials/class-all-in-one-redirection-admin-display.php:1231` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-all-in-one-redirection-admin-display.php
+++ b/admin/partials/class-all-in-one-redirection-admin-display.php
@@ -1231 +1231 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 unlink($import_csv_file);
```

### 🔵 FILE_UPLOAD — `admin/partials/class-all-in-one-redirection-admin-display.php:1098` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-all-in-one-redirection-admin-display.php
+++ b/admin/partials/class-all-in-one-redirection-admin-display.php
@@ -1098 +1098 @@
+						// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 						$uploaded = wp_handle_upload( $_FILES['redirection-file'], array( 'test_form' => false ) );
```

### 🔶 FILE_UPLOAD — `admin/partials/class-all-in-one-redirection-admin-display.php:1061` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in vsz_admin_page_redirection_tool_screen (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `admin/partials/class-all-in-one-redirection-admin-display.php:275` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-all-in-one-redirection-admin-display.php
+++ b/admin/partials/class-all-in-one-redirection-admin-display.php
@@ -275 +275 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $chk_exist_rule_data )   /* never interpolate raw */
 						$chk_exist_rule_data = $wpdb->get_row($wpdb->prepare("select * from {$table_name} where source_url=%s and reg_expression=%s and hide_url=0 and rtype!=404 order by id DESC",$source_url, $regexpression_check));
```

### ⚫ SQLI — `admin/partials/class-all-in-one-redirection-admin-display.php:836` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-all-in-one-redirection-admin-display.php
+++ b/admin/partials/class-all-in-one-redirection-admin-display.php
@@ -836 +836 @@
-						$chk_exist_rule_data = $wpdb->get_row($wpdb->prepare("select * from {$table_name} where source_url=%s and reg_expression=%s and hide_url=0 and rtype!=404 order by id DESC",$source_url, $regexpression_check));	
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $chk_exist_rule_data )   /* never interpolate raw */
+						$chk_exist_rule_data = $wpdb->get_row($wpdb->prepare("select * from {$table_name} where source_url=%s and reg_expression=%s and hide_url=0 and rtype!=404 order by id DESC",$source_url, $regexpression_check));
```

### ⚫ SQLI — `admin/partials/class-all-in-one-redirection-admin-display.php:856` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/class-all-in-one-redirection-admin-display.php
+++ b/admin/partials/class-all-in-one-redirection-admin-display.php
@@ -856 +856 @@
+								// FIX: $wpdb->prepare( "... WHERE col = %s", $del_404_page_all )   /* never interpolate raw */
 								$del_404_page_all = $wpdb->query($wpdb->prepare("DELETE FROM $table_name where id=%d", sanitize_text_field($_POST['page_404_id'])));
```

---

```
======================================
Round Summary

Target:          all-in-one-redirection
Version:         2.3
Finding:         lfi via fopen
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 3
Root Cause:      if(( $handle = fopen( $import_csv_file, 'r' ) ) !== false ){
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
