# Vulnerability Scan Report — `vertical-news-scroller` v1.31

- Generated: 2026-07-29 03:57:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `081ef2491cc24ea0213cb405b2ad7242c0fc9984d434e7402111ad41bf32a4dc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `newsScroller.php:1092` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/newsScroller.php
+++ b/newsScroller.php
@@ -1092 +1092 @@
+                                                                                                            // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                                                                                             <input type="hidden" name="newsid" id="newsid" value="<?php echo intval($_GET['id']); ?>">
```

---

```
======================================
Round Summary

Target:          vertical-news-scroller
Version:         1.31
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
