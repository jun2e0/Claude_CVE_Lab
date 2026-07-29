# Vulnerability Scan Report — `force-regenerate-thumbnails` v2.3.0

- Generated: 2026-07-29 10:13:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9e74501380ee21111f862fdf8d209f68bcdbd278b10138c968e39d4eb8874b9a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `class-forceregeneratethumbnails.php:409` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-forceregeneratethumbnails.php
+++ b/class-forceregeneratethumbnails.php
@@ -409 +409 @@
+			// FIX: esc_html( $_GET['goback'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a href=<?php echo '"' . esc_url( sanitize_text_field( wp_unslash( $_GET['goback'] ) ) ) . '"'; ?>><?php esc_html_e( 'Go back to the previous page.', 'force-regenerate-thumbnails' ); ?></a>
```

---

```
======================================
Round Summary

Target:          force-regenerate-thumbnails
Version:         2.3.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
