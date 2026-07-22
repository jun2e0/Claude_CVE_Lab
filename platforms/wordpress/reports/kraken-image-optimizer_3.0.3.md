# Vulnerability Scan Report — `kraken-image-optimizer` v3.0.3

- Generated: 2026-07-22 09:49:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c6e062a70fe296278215ae63ff33a42a169acba239c2f4d8b1839f77d0551c38`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/class-kraken-io-settings.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-kraken-io-settings.php
+++ b/includes/class-kraken-io-settings.php
@@ -240 +240 @@
+				// FIX: esc_html( $active_tab )   /* or esc_attr / wp_kses_post depending on context */
 				action="<?php echo esc_url(admin_url('options-general.php?page=wp-krakenio&tab=' . $active_tab)); ?>">
```

---

```
======================================
Round Summary

Target:          kraken-image-optimizer
Version:         3.0.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
