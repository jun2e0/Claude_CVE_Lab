# Vulnerability Scan Report — `watermark-pdf` v1.0.6

- Generated: 2026-07-17 17:23:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `934f719dcd5bae3ceef1682eeb554d3d0b6408dcec104135f46dd47750f19973`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `templates/settings-page-template.php:10` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/settings-page-template.php
+++ b/templates/settings-page-template.php
@@ -10 +10 @@
+					// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 					<li class="list-group-item btn d-flex p-0 <?php echo esc_attr( empty( $_GET['tab'] ) || 'status' === sanitize_text_field( wp_unslash( $_GET['tab'] ) ) ? 'active' : '' ); ?>">
```

### ⚫ XSS — `templates/settings-page-template.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/settings-page-template.php
+++ b/templates/settings-page-template.php
@@ -25 +25 @@
+					// FIX: esc_html( $_GET['tab'] )   /* or esc_attr / wp_kses_post depending on context */
 					<li class="list-group-item btn d-flex p-0 <?php echo esc_attr( ! empty( $_GET['tab'] ) && 'fonts' === sanitize_text_field( wp_unslash( $_GET['tab'] ) ) ? 'active' : '' ); ?>">
```

---

```
======================================
Round Summary

Target:          watermark-pdf
Version:         1.0.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
