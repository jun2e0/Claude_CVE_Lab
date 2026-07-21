# Vulnerability Scan Report — `facebook-likebox-widget-and-shortcode` v1.2.3

- Generated: 2026-07-17 08:44:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `898076b027b42ae51a8236bf79046601c1e1e175987247156b3527d08216a61e`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `facebook-likebox-cpt.php:211` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/facebook-likebox-cpt.php
+++ b/facebook-likebox-cpt.php
@@ -211 +211 @@
+				// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 				print_r($_POST);
```

---

```
======================================
Round Summary

Target:          facebook-likebox-widget-and-shortcode
Version:         1.2.3
Finding:         xss via print_r
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      print_r($_POST);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
