# Vulnerability Scan Report — `wp-socializer` v7.9

- Generated: 2026-08-03 02:38:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cb29a51c8cd1f3b3938e6606ff935c0b7a22da4663204d0a0ee247889f1459eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `admin/pages/follow-icons.php:322` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/follow-icons.php
+++ b/admin/pages/follow-icons.php
@@ -322 +322 @@
+        // FIX: esc_html( $_GET[ 'cnt_id' ] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<p class="wpsr_ppe_footer" align="right"><a href="https://www.aakashweb.com/wordpress-plugins/wp-socializer/?utm_source=admin&utm_medium=custom_icons&utm_campaign=wpsr-pro" class="button float_left" target="_blank">Add custom icon <span class="pro_tag">PRO</span></a> <button class="button wpsr_ppe_cancel">Cancel</button> &nbsp; <button class="button button-primary wpsr_ppe_save" data-mode="followbar" data-cnt-id="' . esc_attr( $_GET[ 'cnt_id' ] ) . '" data-prev-id="' . esc_attr( $_GET[ 'prev_id' ] ) . '">Apply settings</button></p>';
```

---

```
======================================
Round Summary

Target:          wp-socializer
Version:         7.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
