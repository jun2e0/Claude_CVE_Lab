# Vulnerability Scan Report — `visibility-logic-elementor` v2.5.0

- Generated: 2026-09-01 04:29:10Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `baf4690557f0ec6c9d76e6d7813ce3be35b418cb61a5751b87e43457bb0d15de`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `core/admin/layout.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/admin/layout.php
+++ b/core/admin/layout.php
@@ -23 +23 @@
+						// FIX: esc_html( $item['link'] )   /* or esc_attr / wp_kses_post depending on context */
 						<a href="<?php echo esc_url( $item['link'] ); ?>" class="ste-no-underline ste-text-white ste-font-medium ste-py-4 ste-px-6 ste-leading-normal focus:ste-shadow-none hover:ste-bg-blue-700 hover:ste-text-white <?php echo esc_attr( $active_class ); ?>">
```

---

```
======================================
Round Summary

Target:          visibility-logic-elementor
Version:         2.5.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
