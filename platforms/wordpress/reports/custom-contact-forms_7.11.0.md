# Vulnerability Scan Report — `custom-contact-forms` v7.11.0

- Generated: 2026-07-20 16:35:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ecfeca5506e3354dd52a81f551b15c2b71c105cc1ded6a0b73e2b21e16cb1ab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 FILE_UPLOAD — `classes/class-ccf-csv-importer.php:357` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_handle_upload, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/class-ccf-csv-importer.php
+++ b/classes/class-ccf-csv-importer.php
@@ -357 +357 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		$uploaded = wp_handle_upload( $_FILES['ccf_csv_file'], $upload_overrides );
```

## Cross-verified false positives

### ⚫ XSS — `classes/class-ccf-csv-importer.php:360` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/class-ccf-csv-importer.php
+++ b/classes/class-ccf-csv-importer.php
@@ -360 +360 @@
+			// FIX: esc_html( $uploaded['error'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div class="notice notice-error"><p>' . esc_html( $uploaded['error'] ) . '</p></div>';
```

---

```
======================================
Round Summary

Target:          custom-contact-forms
Version:         7.11.0
Finding:         file_upload via wp_handle_upload
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $uploaded = wp_handle_upload( $_FILES['ccf_csv_file'], $upload_overrides );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
