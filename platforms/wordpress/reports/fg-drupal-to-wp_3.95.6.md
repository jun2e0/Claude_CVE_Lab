# Vulnerability Scan Report — `fg-drupal-to-wp` v3.95.6

- Generated: 2026-09-24 22:23:24Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3fa34ce55c0de3e58488f917030b01b284f1d5f73734639ae85c9d2b11de9a57`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `admin/class-fg-drupal-to-wp-debug-info.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-fg-drupal-to-wp-debug-info.php
+++ b/admin/class-fg-drupal-to-wp-debug-info.php
@@ -59 +59 @@
+			// FIX: esc_html( $plugin_url )   /* or esc_attr / wp_kses_post depending on context */
 			echo  '  Plugin URL: '. esc_html($plugin_url) . "\n";
```

---

```
======================================
Round Summary

Target:          fg-drupal-to-wp
Version:         3.95.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
