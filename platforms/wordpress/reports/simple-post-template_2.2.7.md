# Vulnerability Scan Report — `simple-post-template` v2.2.7

- Generated: 2026-07-18 13:49:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9723217fa77e16bf95dccca6928eb6adddae3a4c6d5df0865f68583200f12ca6`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `admin/partials/advanced-content-templates-admin-display.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/advanced-content-templates-admin-display.php
+++ b/admin/partials/advanced-content-templates-admin-display.php
@@ -27 +27 @@
+	// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 	<form method="post" action="<?php echo esc_url( isset( $_SERVER['REQUEST_URI'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : '' ); ?>">
```

---

```
======================================
Round Summary

Target:          simple-post-template
Version:         2.2.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
