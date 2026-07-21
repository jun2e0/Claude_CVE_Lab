# Vulnerability Scan Report — `codeflavors-vimeo-video-post-lite` v2.3.7.1

- Generated: 2026-07-20 14:59:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4136ac504ed56f58102f948e014da2ccfe55af02072f191837db964a3dfe7c15`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/libs/admin/table/video-list-table.class.php:265` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/libs/admin/table/video-list-table.class.php
+++ b/includes/libs/admin/table/video-list-table.class.php
@@ -265 +265 @@
+// FIX: esc_html( $categories_select )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $categories_select; ?>
```

## Cross-verified false positives

### ⚫ XSS — `views/import_videos.php:83` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/import_videos.php
+++ b/views/import_videos.php
@@ -83 +83 @@
+					// FIX: esc_html( $_GET['cvm_album_user'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="cvm_album_user" id="cvm_album_user" value="<?php echo isset( $_GET['cvm_album_user'] ) ? esc_attr( $_GET['cvm_album_user'] ) : '';?>" placeholder="<?php echo esc_attr( __('Album owner user ID','codeflavors-vimeo-video-post-lite') );?>" />
```

### ⚫ XSS — `views/import_videos.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/import_videos.php
+++ b/views/import_videos.php
@@ -101 +101 @@
+					// FIX: esc_html( $_GET['cvm_query'] )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="cvm_query" id="cvm_query" value="<?php echo  isset( $_GET['cvm_query'] ) ? esc_attr( $_GET['cvm_query'] ) : '';?>" />
```

### ⚫ XSS — `views/import_videos.php:150` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/import_videos.php
+++ b/views/import_videos.php
@@ -150 +150 @@
+                    // FIX: esc_html( $_GET['cvm_search_results'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="text" name="cvm_search_results" id="cvm_search_results" value="<?php echo  isset( $_GET['cvm_search_results'] ) ? esc_attr( $_GET['cvm_search_results'] ) : '';?>" placeholder="<?php _e('enter optional search query', 'codeflavors-vimeo-video-post-lite');?>" size="25">
```

---

```
======================================
Round Summary

Target:          codeflavors-vimeo-video-post-lite
Version:         2.3.7.1
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      <?php echo $categories_select; ?>
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
