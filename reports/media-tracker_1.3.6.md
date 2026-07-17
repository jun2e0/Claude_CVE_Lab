# Vulnerability Scan Report — `media-tracker` v1.3.6

- Generated: 2026-07-17 08:29:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `84b5ec69c9d8fb7c30056df6a3001a93e5e7fca416918d0b54bf8d738e2bc986`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `includes/Admin/views/unused-media-list.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/views/unused-media-list.php
+++ b/includes/Admin/views/unused-media-list.php
@@ -232 +232 @@
+						// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 						search: '<?php echo esc_js( isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>',
```

### ⚫ XSS — `includes/Admin/views/unused-media-list.php:233` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/views/unused-media-list.php
+++ b/includes/Admin/views/unused-media-list.php
@@ -233 +233 @@
+						// FIX: esc_html( $_GET['author'] )   /* or esc_attr / wp_kses_post depending on context */
 						author_id: '<?php echo esc_js( isset( $_GET['author'] ) ? intval( $_GET['author'] ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>'
```

---

```
======================================
Round Summary

Target:          media-tracker
Version:         1.3.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
