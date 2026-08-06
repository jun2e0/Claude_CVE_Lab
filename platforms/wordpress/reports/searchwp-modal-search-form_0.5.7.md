# Vulnerability Scan Report — `searchwp-modal-search-form` v0.5.7

- Generated: 2026-08-06 07:48:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8eb4f2078c39a7b0c4d9b146103cb09292f6a00f2b700bbc2c1a085601b8d791`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/Plugin.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Plugin.php
+++ b/includes/Plugin.php
@@ -218 +218 @@
+        // FIX: esc_html( $modal_hash )   /* or esc_attr / wp_kses_post depending on context */
         <div class="searchwp-modal-form" id="<?php echo esc_attr( 'searchwp-modal-' . $modal_hash ); ?>" aria-hidden="true">
```

---

```
======================================
Round Summary

Target:          searchwp-modal-search-form
Version:         0.5.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
