# Vulnerability Scan Report — `wp-pocket-urls` v1.0.4

- Generated: 2026-07-17 17:44:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c9df6a5a5f48c3eb35f571859c192dc268a5ddcb0a553f71cba03bc0b3d52af2`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `assets/views/clicks_details.php:62` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/assets/views/clicks_details.php
+++ b/assets/views/clicks_details.php
@@ -62 +62 @@
+					// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="<?php echo esc_url($_SERVER["REQUEST_URI"] ."&click_details_page=$i");?>"><?php echo esc_html($i); ?></a>
```

---

```
======================================
Round Summary

Target:          wp-pocket-urls
Version:         1.0.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
