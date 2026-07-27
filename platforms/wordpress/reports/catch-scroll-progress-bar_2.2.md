# Vulnerability Scan Report — `catch-scroll-progress-bar` v2.2

- Generated: 2026-07-27 09:42:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d2bc1a353f225ddcbab839af348701e7bad36b1536b9e0b72a87cd39754c701`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/ctp-tabs-removal.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/ctp-tabs-removal.php
+++ b/includes/ctp-tabs-removal.php
@@ -107 +107 @@
+			// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html((string) $value);
```

---

```
======================================
Round Summary

Target:          catch-scroll-progress-bar
Version:         2.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
