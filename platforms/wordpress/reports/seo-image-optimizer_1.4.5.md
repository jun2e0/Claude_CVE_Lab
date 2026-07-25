# Vulnerability Scan Report — `seo-image-optimizer` v1.4.5

- Generated: 2026-07-25 01:41:08Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `fc9a0e4347be15036fa21a246a40268fbdce5c964f1c165f93bb6cc4b886acde`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

## Cross-verified false positives

### ⚫ XSS — `options/option-data.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options/option-data.php
+++ b/options/option-data.php
@@ -18 +18 @@
+            // FIX: esc_html( $wl_wsio_options['wsio_override_alt_value'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html($wl_wsio_options['wsio_override_alt_value'] = sanitize_text_field($_POST['wsio_override_alt_value']));
```

### ⚫ XSS — `options/option-data.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options/option-data.php
+++ b/options/option-data.php
@@ -24 +24 @@
+            // FIX: esc_html( $wl_wsio_options['wsio_override_title_value'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html($wl_wsio_options['wsio_override_title_value'] = sanitize_text_field($_POST['wsio_override_title_value']));
```

### ⚫ XSS — `options/option-data.php:30` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options/option-data.php
+++ b/options/option-data.php
@@ -30 +30 @@
+            // FIX: esc_html( $wl_wsio_options['wsio_override_alt_custom_value'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html($wl_wsio_options['wsio_override_alt_custom_value'] = sanitize_text_field($_POST['wsio_override_alt_custom_value']));
```

### ⚫ XSS — `options/option-data.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options/option-data.php
+++ b/options/option-data.php
@@ -85 +85 @@
+            // FIX: esc_html( $wl_wsio_options['wsio_image_resize_yesno'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html($wl_wsio_options['wsio_image_resize_yesno'] = sanitize_text_field($_POST['wsio_image_resize_yesno']));
```

### ⚫ XSS — `options/option-data.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options/option-data.php
+++ b/options/option-data.php
@@ -90 +90 @@
+            // FIX: esc_html( $wl_wsio_options['wsio_image_recompress_yesno'] )   /* or esc_attr / wp_kses_post depending on context */
             echo esc_html($wl_wsio_options['wsio_image_recompress_yesno'] = sanitize_text_field($_POST['wsio_image_recompress_yesno']));
```

---

```
======================================
Round Summary

Target:          seo-image-optimizer
Version:         1.4.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
