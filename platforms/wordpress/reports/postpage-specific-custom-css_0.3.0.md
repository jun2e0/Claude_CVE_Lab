# Vulnerability Scan Report — `postpage-specific-custom-css` v0.3.0

- Generated: 2026-07-23 13:37:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1450745ac97cc9c51960c0c413a4bcfca924454279370307ab562f6600da7ff0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `post-page-specific-custom-css.php:418` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/post-page-specific-custom-css.php
+++ b/post-page-specific-custom-css.php
@@ -418 +418 @@
+                // FIX: esc_html( $phylax_ppsccss_css )   /* or esc_attr / wp_kses_post depending on context */
                 echo esc_textarea( $phylax_ppsccss_css ); ?></textarea>
```

---

```
======================================
Round Summary

Target:          postpage-specific-custom-css
Version:         0.3.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
