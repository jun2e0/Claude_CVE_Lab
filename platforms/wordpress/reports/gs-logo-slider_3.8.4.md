# Vulnerability Scan Report — `gs-logo-slider` v3.8.4

- Generated: 2026-07-27 07:13:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `81eb98029a10899c1d82c1562fef6aed11477548bf4f077fded2e5fcd76947eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `includes/import-export.php:99` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/import-export.php
+++ b/includes/import-export.php
@@ -99 +99 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if (move_uploaded_file($file_tmp_path, $dest_file_path)) {
```

### 🟢 PATH_TRAVERSAL — `includes/import-export.php:104` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/import-export.php
+++ b/includes/import-export.php
@@ -104 +104 @@
+// FIX: sanitize_file_name( basename( $dest_file_path ) ) + base-dir containment check
 unlink($dest_file_path);
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/sortable.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sort_logos`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax gs_logo_save_logo_order() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/sortable.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sortable.php
+++ b/includes/sortable.php
@@ -173 +173 @@
+						// FIX: esc_html( $object_type )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="<?php echo $object_type === 'gs-logo-slider' ? 'gs-sort-active' : ''; ?>" href="<?php echo esc_url( $this->get_url_with_object_type('gs-logo-slider') ); ?>">Logos</a>
```

### ⚫ XSS — `includes/sortable.php:174` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/sortable.php
+++ b/includes/sortable.php
@@ -174 +174 @@
+						// FIX: esc_html( $object_type )   /* or esc_attr / wp_kses_post depending on context */
 						<a class="<?php echo $object_type === 'logo-category' ? 'gs-sort-active' : ''; ?>" href="<?php echo esc_url( $this->get_url_with_object_type('logo-category') ); ?>">Categories</a>
```

---

```
======================================
Round Summary

Target:          gs-logo-slider
Version:         3.8.4
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      if (move_uploaded_file($file_tmp_path, $dest_file_path)) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
