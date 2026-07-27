# Vulnerability Scan Report — `smart-smtp` v1.2.0

- Generated: 2026-07-27 06:48:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `09229b4da310abf42d8805d2d31d07e6f77d8f01efbb663dc8e5b215c650ea45`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/Controller/Admin/AdminController.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Controller/Admin/AdminController.php
+++ b/includes/Controller/Admin/AdminController.php
@@ -53 +53 @@
+				// FIX: esc_html( $_GET['code'] )   /* or esc_attr / wp_kses_post depending on context */
 				<p><input type="text" readonly value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['code'] ) ) ); ?>" /></p>
```

---

```
======================================
Round Summary

Target:          smart-smtp
Version:         1.2.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
