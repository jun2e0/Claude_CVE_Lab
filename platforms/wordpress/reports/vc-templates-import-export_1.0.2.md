# Vulnerability Scan Report — `vc-templates-import-export` v1.0.2

- Generated: 2026-08-18 10:52:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10bff29d550a6a2b1f3e7c6550368c54f73c65439235dd994e4e3fbcdb2c0a26`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 FILE_UPLOAD — `vc-templates-import-export.php:183` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/vc-templates-import-export.php
+++ b/vc-templates-import-export.php
@@ -183 +183 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$upload = wp_handle_upload( $_FILES['file-upload'], array( 'test_form' => false ) );
```

### 🔶 FILE_UPLOAD — `vc-templates-import-export.php:180` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in upload_file (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `vc-templates-import-export.php:96` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vc-templates-import-export.php
+++ b/vc-templates-import-export.php
@@ -96 +96 @@
+							// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="?page=vc-templates-import-export&tab=export" class="nav-tab <?php echo $active_tab == 'export' ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Export', 'vc-templates-import-export' ); ?></a>
```

### ⚫ XSS — `vc-templates-import-export.php:97` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/vc-templates-import-export.php
+++ b/vc-templates-import-export.php
@@ -97 +97 @@
+							// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 							<a href="?page=vc-templates-import-export&tab=import" class="nav-tab <?php echo $active_tab == 'import' ? 'nav-tab-active' : ''; ?>"><?php esc_html_e( 'Import', 'vc-templates-import-export' ); ?></a>
```

---

```
======================================
Round Summary

Target:          vc-templates-import-export
Version:         1.0.2
Finding:         file_upload via wp_handle_upload
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $upload = wp_handle_upload( $_FILES['file-upload'], array( 'test_form' => false 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
