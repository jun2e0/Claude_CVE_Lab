# Vulnerability Scan Report — `real-time-find-and-replace` v4.3

- Generated: 2026-07-29 04:36:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f8761d40e9e716181a134a04e24cd0b5b4c2d6b79fedb5b25de2cd2fca6c4e46`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `real-time-find-and-replace.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/real-time-find-and-replace.php
+++ b/real-time-find-and-replace.php
@@ -99 +99 @@
+		// FIX: esc_html( $_SERVER["REQUEST_URI"] )   /* or esc_attr / wp_kses_post depending on context */
 		<form method="post" action="<?php echo esc_url( $_SERVER["REQUEST_URI"] ); ?>">
```

---

```
======================================
Round Summary

Target:          real-time-find-and-replace
Version:         4.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
