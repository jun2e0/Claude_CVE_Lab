# Vulnerability Scan Report — `widget-visibility-without-jetpack` v1.2

- Generated: 2026-08-19 12:07:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b781bced9b350070668c3d05aceee69f0a249d951bdf4ee463958a3b88f03bd9`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `widget-visibility/widget-conditions.php:293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widget-visibility/widget-conditions.php
+++ b/widget-visibility/widget-conditions.php
@@ -293 +293 @@
+			// FIX: esc_html( $_POST['widget-conditions-visible'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="widget-conditions-visible" value="<?php if ( isset( $_POST['widget-conditions-visible'] ) ) { echo esc_attr( $_POST['widget-conditions-visible'] ); } else { ?>0<?php } ?>" />
```

---

```
======================================
Round Summary

Target:          widget-visibility-without-jetpack
Version:         1.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
