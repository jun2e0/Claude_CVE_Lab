# Vulnerability Scan Report — `views-for-wpforms-lite` v3.4.7

- Generated: 2026-07-18 13:45:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `baa4ea5a4fad25b8ef35069d467c0223cc3f48d99c8db15b218299d2c3f3e4e0`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `inc/admin/class-wpforms-views-ajax.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-wpforms-views-ajax.php
+++ b/inc/admin/class-wpforms-views-ajax.php
@@ -25 +25 @@
+		// FIX: esc_html( $_POST['form_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo wpforms_views_get_form_fields( sanitize_text_field( $_POST['form_id'] ) );
```

---

```
======================================
Round Summary

Target:          views-for-wpforms-lite
Version:         3.4.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
