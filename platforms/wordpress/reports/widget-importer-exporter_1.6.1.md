# Vulnerability Scan Report — `widget-importer-exporter` v1.6.1

- Generated: 2026-07-29 07:06:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fed2411c3f7c82a2e09d638d57719209df9cffc711a166282bbef509ee4d5473`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `includes/import.php:187` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file)]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/includes/import.php
+++ b/includes/import.php
@@ -187 +187 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = implode('', file($file));
```

### 🟢 PATH_TRAVERSAL — `includes/import.php:191` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/import.php
+++ b/includes/import.php
@@ -191 +191 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 unlink($file);
```

### 🔵 FILE_UPLOAD — `includes/import.php:143` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/import.php
+++ b/includes/import.php
@@ -143 +143 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$file_data = wp_handle_upload($uploaded_file, array(
```

## Cross-verified false positives

### ⚫ XSS — `includes/page.php:131` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/page.php
+++ b/includes/page.php
@@ -131 +131 @@
+			// FIX: esc_html( $self )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url(admin_url(basename($self) . '?page=' . $page . '&export=1&wie_export_nonce=' . wp_create_nonce('wie_export'))); ?>" id="wie-export-button" class="button button-primary">
```

---

```
======================================
Round Summary

Target:          widget-importer-exporter
Version:         1.6.1
Finding:         lfi via file
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      $data = implode('', file($file));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
