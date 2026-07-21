# Vulnerability Scan Report — `code-snippets` v3.9.6

- Generated: 2026-07-17 02:41:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ab5822db426858b43d7c010481a87d0eaffb056cc483e93e057d96f6e6fdd4f4`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `php/views/partials/cloud-search.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/php/views/partials/cloud-search.php
+++ b/php/views/partials/cloud-search.php
@@ -37 +37 @@
+		// FIX: esc_html( $_REQUEST['type'] )   /* or esc_attr / wp_kses_post depending on context */
 		printf( '<input type="hidden" name="type" value="%s">', esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['type'] ) ) ) );
```

---

```
======================================
Round Summary

Target:          code-snippets
Version:         3.9.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
