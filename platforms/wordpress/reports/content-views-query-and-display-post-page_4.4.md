# Vulnerability Scan Report — `content-views-query-and-display-post-page` v4.4

- Generated: 2026-07-24 14:14:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `71f5626a7fc8d1fc0c223e758395d7811d710713d5c3b81a5a042c8130808e44`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/functions.php:1256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1256 +1256 @@
+			// FIX: esc_html( $view_id )   /* or esc_attr / wp_kses_post depending on context */
 			echo PT_CV_Functions::view_process_settings( $view_id, $settings, array( 'page' => absint( $_POST[ 'page' ] ) ) );
```

---

```
======================================
Round Summary

Target:          content-views-query-and-display-post-page
Version:         4.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
