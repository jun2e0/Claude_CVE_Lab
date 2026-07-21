# Vulnerability Scan Report — `store-locator-widget` v2026r3

- Generated: 2026-07-18 07:08:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dfa5d669d0b703e584ee2d223ab030b886a3eb451314a54b4888c98adecf8adb`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `admin_page.php:45` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin_page.php
+++ b/admin_page.php
@@ -45 +45 @@
+	// FIX: esc_html( $_GET['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 	if ( isset( $_GET['nonce'] ) && wp_verify_nonce(sanitize_text_field(wp_unslash($_GET['nonce'])), 'settings-saved-nonce' )) echo '<div class="updated"><p>Settings updated successfully.</p></div>';
```

---

```
======================================
Round Summary

Target:          store-locator-widget
Version:         2026r3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/failed.json updated
Next Step:       no candidates; move on
======================================
```
