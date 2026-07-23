# Vulnerability Scan Report — `mailchimp-top-bar` v1.7.6

- Generated: 2026-07-23 10:42:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4fccfbd91dfff0a2034b2aa7cd394ffedf1175100ee3538f723fac8050e76708`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `src/class-bar.php:449` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/class-bar.php
+++ b/src/class-bar.php
@@ -449 +449 @@
+            // FIX: esc_html( $hide )   /* or esc_attr / wp_kses_post depending on context */
             <div class="mctb-bar" style="<?php echo esc_attr($hide ? "display: none;" : ""); ?>">
```

---

```
======================================
Round Summary

Target:          mailchimp-top-bar
Version:         1.7.6
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
