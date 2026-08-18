# Vulnerability Scan Report — `themezee-widget-bundle` v1.8

- Generated: 2026-08-18 02:26:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2752e220294b165df5fd0e2c4cb86bd92a6e5a98d781fb12524a2a16c6c64e09`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/modules/class-tzwb-widget-visibility.php:269` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/modules/class-tzwb-widget-visibility.php
+++ b/includes/modules/class-tzwb-widget-visibility.php
@@ -269 +269 @@
+			// FIX: esc_html( $_POST['widget-conditions-visible'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="widget-conditions-visible" value="<?php if ( isset( $_POST['widget-conditions-visible'] ) ) { echo esc_attr( $_POST['widget-conditions-visible'] ); } else { ?>0<?php } ?>" />
```

---

```
======================================
Round Summary

Target:          themezee-widget-bundle
Version:         1.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
