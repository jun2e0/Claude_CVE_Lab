# Vulnerability Scan Report — `database-for-wpforms` v1.1.0

- Generated: 2026-07-24 01:55:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2c9c87f5b8bcddf0c80dc9861b8762f65e9a32c64558901f4e3e40654853a93c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `inc/class-sub-page.php:458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-sub-page.php
+++ b/inc/class-sub-page.php
@@ -458 +458 @@
+        // FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
         echo "<a href='". esc_url( $_SERVER['REQUEST_URI'] )."&wpforms-csv=true&nonce=".$nonce."' style='float:right; margin:0;' class='button'>";
```

---

```
======================================
Round Summary

Target:          database-for-wpforms
Version:         1.1.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
