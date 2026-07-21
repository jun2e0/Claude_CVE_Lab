# Vulnerability Scan Report — `locatoraid` v3.9.72

- Generated: 2026-07-18 13:33:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f95913392533a3fcee87c262415b1a3bd8fbd9474308c3a16f1682a6ae6a0139`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `modules/widget.wordpress/blocks.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/widget.wordpress/blocks.php
+++ b/modules/widget.wordpress/blocks.php
@@ -124 +124 @@
+// FIX: esc_html( $label )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" placeholder="<?= esc_html($label); ?>" name="lpr-search" value="<?= esc_attr($searchValue); ?>" id="lpr-search" class="search-field" />
```

### ⚫ XSS — `modules/widget.wordpress/widget_searchform_view_front.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/widget.wordpress/widget_searchform_view_front.php
+++ b/modules/widget.wordpress/widget_searchform_view_front.php
@@ -7 +7 @@
+// FIX: esc_html( $label )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" placeholder="<?php echo esc_attr($label); ?>" name="lpr-search" value="<?php echo esc_attr($search_value); ?>" id="lpr-search" class="search-field" />
```

---

```
======================================
Round Summary

Target:          locatoraid
Version:         3.9.72
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
