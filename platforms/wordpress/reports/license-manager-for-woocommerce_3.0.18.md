# Vulnerability Scan Report — `license-manager-for-woocommerce` v3.0.18

- Generated: 2026-07-20 16:30:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32be061b5fc900d9c122a6b9e53c78ec8426ec261d7aaf6f6724bccfba21f00a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `includes/Import.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/Import.php
+++ b/includes/Import.php
@@ -54 +54 @@
+        // FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
         if (!move_uploaded_file($fileName, $filePath)) {
```

### 🟡 SQLI — `includes/Lists/GeneratorsList.php:61` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Lists/GeneratorsList.php
+++ b/includes/Lists/GeneratorsList.php
@@ -61 +61 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results($sql, ARRAY_A);
```

### 🟡 SQLI — `includes/Lists/LicensesList.php:905` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Lists/LicensesList.php
+++ b/includes/Lists/LicensesList.php
@@ -905 +905 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 return $wpdb->get_results($sql, ARRAY_A);
```

## Cross-verified false positives

### ⚫ XSS — `templates/generators/page-edit.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/generators/page-edit.php
+++ b/templates/generators/page-edit.php
@@ -31 +31 @@
+    // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="id" value="<?php echo esc_html(absint($_GET['id']));?>">
```

---

```
======================================
Round Summary

Target:          license-manager-for-woocommerce
Version:         3.0.18
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      if (!move_uploaded_file($fileName, $filePath)) {
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
