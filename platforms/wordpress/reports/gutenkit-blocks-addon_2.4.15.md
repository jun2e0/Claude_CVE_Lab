# Vulnerability Scan Report — `gutenkit-blocks-addon` v2.4.15

- Generated: 2026-07-28 14:40:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0cd46fbad9fe949c4d7dcefa93a90b3ae45ba97d9a113ad775913acd586bdb4e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ FILE_UPLOAD — `includes/Routes/MediaUploadFromUrl.php:58` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/Routes/MediaUploadFromUrl.php
+++ b/includes/Routes/MediaUploadFromUrl.php
@@ -58 +58 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$downloaded_file = \download_url( $image['url'] );
```

## Cross-verified false positives

### ⚫ XSS — `includes/Core/ClassManager.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Core/ClassManager.php
+++ b/includes/Core/ClassManager.php
@@ -146 +146 @@
+                    // FIX: esc_html( $parent )   /* or esc_attr / wp_kses_post depending on context */
                     echo '<option value="' . esc_attr($parent->ID) . '" ' . $selected . '>' . esc_html($parent->post_title) . '</option>';
```

---

```
======================================
Round Summary

Target:          gutenkit-blocks-addon
Version:         2.4.15
Finding:         file_upload via download_url
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      $downloaded_file = \download_url( $image['url'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
