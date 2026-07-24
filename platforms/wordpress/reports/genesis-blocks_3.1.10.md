# Vulnerability Scan Report — `genesis-blocks` v3.1.10

- Generated: 2026-07-24 04:44:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ddbe0f85b75b008c600d79028a3b1a7cabf4ef348cb8973033e456160dec4570`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `src/blocks/block-newsletter/index.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/blocks/block-newsletter/index.php
+++ b/src/blocks/block-newsletter/index.php
@@ -34 +34 @@
+		// FIX: esc_html( $_GET['gb-newsletter-submission-message'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<p class="gb-newsletter-submission-message">' . esc_html( urldecode( sanitize_text_field( wp_unslash( $_GET['gb-newsletter-submission-message'] ) ) ) );
```

---

```
======================================
Round Summary

Target:          genesis-blocks
Version:         3.1.10
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
