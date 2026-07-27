# Vulnerability Scan Report — `fg-joomla-to-wordpress` v4.34.0

- Generated: 2026-07-27 04:34:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `11d332d44f8a9049da92c00f5c6ea937de8fa581781ddde6c927109e3c02cd57`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `admin/class-fg-joomla-to-wordpress-debug-info.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-fg-joomla-to-wordpress-debug-info.php
+++ b/admin/class-fg-joomla-to-wordpress-debug-info.php
@@ -59 +59 @@
+			// FIX: esc_html( $plugin_url )   /* or esc_attr / wp_kses_post depending on context */
 			echo  '  Plugin URL: '. esc_html($plugin_url) . "\n";
```

---

```
======================================
Round Summary

Target:          fg-joomla-to-wordpress
Version:         4.34.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
