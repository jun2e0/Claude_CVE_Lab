# Vulnerability Scan Report — `publishpress-statuses` v1.3.4

- Generated: 2026-07-27 10:25:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c66504e0bcc28f3fe3d9f592a01c428836226dca9412e97157e0012879dc1f7f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `StatusesUI.php:1381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/StatusesUI.php
+++ b/StatusesUI.php
@@ -1381 +1381 @@
+                                    // FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
                                     $('tr.pp-settings-<?php echo esc_attr($current_tab);?>').show();
```

---

```
======================================
Round Summary

Target:          publishpress-statuses
Version:         1.3.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
