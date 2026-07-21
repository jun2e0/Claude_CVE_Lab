# Vulnerability Scan Report — `post-export-import-with-media` v1.13.2

- Generated: 2026-07-17 05:09:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `17659d971bed2d89b309e528acfd0932ca71792ed6b06424e88bd4588774aec4`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ FILE_UPLOAD — `includes/class-themes-plugins-handler.php:537` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-themes-plugins-handler.php
+++ b/includes/class-themes-plugins-handler.php
@@ -537 +537 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( ! move_uploaded_file( $uploaded_file['tmp_name'], $temp_zip ) ) {
```

### ⚪ FILE_UPLOAD — `includes/class-themes-plugins-handler.php:713` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-themes-plugins-handler.php
+++ b/includes/class-themes-plugins-handler.php
@@ -713 +713 @@
+		// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 		if ( ! move_uploaded_file( $uploaded_file['tmp_name'], $temp_zip ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-cpt-acf-exporter.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:peim_get_cpt_posts_list`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_get_cpt_posts_list() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          post-export-import-with-media
Version:         1.13.2
Finding:         file_upload via move_uploaded_file
Status:          needs_review
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      if ( ! move_uploaded_file( $uploaded_file['tmp_name'], $temp_zip ) ) {
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
