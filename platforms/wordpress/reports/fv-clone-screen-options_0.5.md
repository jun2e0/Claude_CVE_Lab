# Vulnerability Scan Report — `fv-clone-screen-options` v0.5

- Generated: 2026-08-19 01:05:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `25af7f0151692d508ed69b2e4a298b51eba66c213897959157d87703a59bf4af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `fv-screen-options.php:193` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/fv-screen-options.php
+++ b/fv-screen-options.php
@@ -193 +193 @@
+        // FIX: esc_html( $action )   /* or esc_attr / wp_kses_post depending on context */
         <div id="message" class="updated fade"><p><?php printf( 'Screen Options %s from %s.', esc_html( $action ), esc_html( $display_name ) ); ?></p></div>
```

---

```
======================================
Round Summary

Target:          fv-clone-screen-options
Version:         0.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
