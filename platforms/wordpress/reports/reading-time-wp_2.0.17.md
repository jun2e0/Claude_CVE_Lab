# Vulnerability Scan Report — `reading-time-wp` v2.0.17

- Generated: 2026-08-03 02:39:06Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0476130a7b5285f3d720c06e89eb8a9d9a73c6f93bff8578d9bb7e11d4c1ff9e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 4 |

## Cross-verified false positives

### ⚫ XSS — `rt-reading-time-admin.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/rt-reading-time-admin.php
+++ b/rt-reading-time-admin.php
@@ -109 +109 @@
+		// FIX: esc_html( $reading_time_check )   /* or esc_attr / wp_kses_post depending on context */
 		<p><?php esc_html_e( 'Insert Reading Time before content: ', 'reading-time-wp' ); ?><input type="checkbox" name="rt_reading_time_check" <?php echo ( true == $reading_time_check ) ? 'checked' : ''; ?> size="20"></p>
```

### ⚫ XSS — `rt-reading-time-admin.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/rt-reading-time-admin.php
+++ b/rt-reading-time-admin.php
@@ -110 +110 @@
+		// FIX: esc_html( $reading_time_check_excerpt )   /* or esc_attr / wp_kses_post depending on context */
 		<p><?php esc_html_e( 'Insert Reading Time before excerpt: ', 'reading-time-wp' ); ?><input type="checkbox" name="rt_reading_time_check_excerpt" <?php echo ( true == $reading_time_check_excerpt ) ? 'checked' : ''; ?> size="20"></p>
```

### ⚫ XSS — `rt-reading-time-admin.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/rt-reading-time-admin.php
+++ b/rt-reading-time-admin.php
@@ -111 +111 @@
+		// FIX: esc_html( $reading_time_exclude_images )   /* or esc_attr / wp_kses_post depending on context */
 		<p><?php esc_html_e( 'Exclude images from the reading time: ', 'reading-time-wp' ); ?><input type="checkbox" name="rt_reading_time_images" <?php echo ( true === $reading_time_exclude_images ) ? 'checked' : ''; ?> size="20"></p>
```

### ⚫ XSS — `rt-reading-time-admin.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/rt-reading-time-admin.php
+++ b/rt-reading-time-admin.php
@@ -112 +112 @@
+		// FIX: esc_html( $reading_time_shortcodes )   /* or esc_attr / wp_kses_post depending on context */
 		<p><?php esc_html_e( 'Include shortcodes in the reading time: ', 'reading-time-wp' ); ?><input type="checkbox" name="rt_reading_time_shortcodes" <?php echo ( true === $reading_time_shortcodes ) ? 'checked' : ''; ?> size="20"></p>
```

---

```
======================================
Round Summary

Target:          reading-time-wp
Version:         2.0.17
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 4
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
