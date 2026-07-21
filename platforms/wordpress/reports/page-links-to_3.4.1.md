# Vulnerability Scan Report — `page-links-to` v3.4.1

- Generated: 2026-07-17 08:29:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e0b3e1f36af06f452cd96bca036711d4735adf495e66a9c227f0c94a6b4da91`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `classes/plugin.php:585` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/plugin.php
+++ b/classes/plugin.php
@@ -585 +585 @@
+			// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 			<p><input placeholder="http://" name="cws_links_to" type="text" id="cws-links-to" value="<?php echo esc_attr( $url ); ?>" /></p>
```

---

```
======================================
Round Summary

Target:          page-links-to
Version:         3.4.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
