# Vulnerability Scan Report — `boldgrid-backup` v1.17.3

- Generated: 2026-07-29 05:20:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5c5b1f245361ab6997599b9d298c06b45596720f24442ae8fbc6e0ea778adcc0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `admin/class-boldgrid-backup-admin-folder-exclusion.php:172` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/class-boldgrid-backup-admin-folder-exclusion.php
+++ b/admin/class-boldgrid-backup-admin-folder-exclusion.php
@@ -172 +172 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = $this->in_ajax_preview ? $_POST['include'] : $this->from_settings( 'include' );
```

### 🟠 FILE_UPLOAD — `admin/class-boldgrid-backup-admin-upload.php:304` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/admin/class-boldgrid-backup-admin-upload.php
+++ b/admin/class-boldgrid-backup-admin-upload.php
@@ -304 +304 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$movefile = wp_handle_upload( $_FILES['file'], $upload_overrides );
```

### 🟡 XSS — `admin/partials/tools/local-remote.php:170` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/tools/local-remote.php
+++ b/admin/partials/tools/local-remote.php
@@ -170 +170 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf(
```

### 🟢 PATH_TRAVERSAL — `admin/class-boldgrid-backup-admin-db-import.php:176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/admin/class-boldgrid-backup-admin-db-import.php
+++ b/admin/class-boldgrid-backup-admin-db-import.php
@@ -176 +176 @@
+// FIX: sanitize_file_name( basename( $log_file ) ) + base-dir containment check
 file_put_contents( $log_file, json_encode( $import_stats ) );
```

### 🟢 PATH_TRAVERSAL — `admin/class-boldgrid-backup-admin-db-import.php:201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [second-order stored->read]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/admin/class-boldgrid-backup-admin-db-import.php
+++ b/admin/class-boldgrid-backup-admin-db-import.php
@@ -201 +201 @@
+// FIX: sanitize_file_name( basename( $log_file ) ) + base-dir containment check
 file_put_contents( $log_file, json_encode( $import_stats ) );
```

### 🟢 LFI — `admin/class-boldgrid-backup-admin-folder-exclusion.php:183` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/class-boldgrid-backup-admin-folder-exclusion.php
+++ b/admin/class-boldgrid-backup-admin-folder-exclusion.php
@@ -183 +183 @@
+// FIX: use an allowlist; validate_file($includes) and restrict to a known base dir
 foreach ( $includes as $include ) {
```

### 🟢 LFI — `admin/class-boldgrid-backup-admin-settings.php:813` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/class-boldgrid-backup-admin-settings.php
+++ b/admin/class-boldgrid-backup-admin-settings.php
@@ -813 +813 @@
+// FIX: use an allowlist; validate_file($settings['folder_exclusion_include']) and restrict to a known base dir
 $settings['folder_exclusion_include'] = $this->core->folder_exclusion->from_post( 'include' );
```

### 🟢 XSS — `admin/class-boldgrid-backup-admin-support.php:205` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/admin/class-boldgrid-backup-admin-support.php
+++ b/admin/class-boldgrid-backup-admin-support.php
@@ -205 +205 @@
+// FIX: esc_html( $boldgrid_settings['library'] )   /* or esc_attr / wp_kses_post depending on context */
 ! empty( $boldgrid_settings['library'] ) ? '<pre>' . print_r( $boldgrid_settings['library'], 1 ) . '</pre>' : __( 'None', 'boldgrid-backup' ) // phpcs:ignore
```

### 🟢 LFI — `admin/migrate/class-boldgrid-backup-admin-migrate-rx-rest.php:856` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/admin/migrate/class-boldgrid-backup-admin-migrate-rx-rest.php
+++ b/admin/migrate/class-boldgrid-backup-admin-migrate-rx-rest.php
@@ -856 +856 @@
+// FIX: use an allowlist; validate_file($log_data) and restrict to a known base dir
 $log_data                       = file_get_contents( $log_file );
```

## Cross-verified false positives

### ⚫ LFI — `admin/class-boldgrid-backup-admin-folder-exclusion.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-boldgrid-backup-admin-folder-exclusion.php
+++ b/admin/class-boldgrid-backup-admin-folder-exclusion.php
@@ -529 +529 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = isset( $_POST['include'] ) ? sanitize_text_field( $_POST['include'] ) : null;
```

---

```
======================================
Round Summary

Target:          boldgrid-backup
Version:         1.17.3
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      $include = $this->in_ajax_preview ? $_POST['include'] : $this->from_settings( 'i
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
