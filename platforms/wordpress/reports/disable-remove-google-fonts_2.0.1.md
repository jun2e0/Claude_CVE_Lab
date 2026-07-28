# Vulnerability Scan Report — `disable-remove-google-fonts` v2.0.1

- Generated: 2026-07-28 12:55:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dea7ced57570d92093fd3075dae2cc87af36aeabd87d058bf3977b67454beeee`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `admin/class-drgf-admin.php:289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-drgf-admin.php
+++ b/admin/class-drgf-admin.php
@@ -289 +289 @@
+		// FIX: esc_html( $scan_url )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="drgf-audit" id="drgf-audit"<?php echo $scan_url ? ' data-scan-url="' . esc_attr( $scan_url ) . '"' : ''; ?>>
```

---

```
======================================
Round Summary

Target:          disable-remove-google-fonts
Version:         2.0.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
