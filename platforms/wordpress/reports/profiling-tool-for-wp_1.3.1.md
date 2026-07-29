# Vulnerability Scan Report — `profiling-tool-for-wp` v1.3.1

- Generated: 2026-07-29 23:18:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ce0b2bdad9741694a23a92fdfb98e682c84b7dd5f2e07d5e4d8c8cdb1cc1292`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `acciones.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/acciones.php
+++ b/acciones.php
@@ -48 +48 @@
+                // FIX: esc_html( $_GET['plugin'] )   /* or esc_attr / wp_kses_post depending on context */
                 exit('disabled: ' . esc_html( sanitize_text_field( wp_unslash( $_GET['plugin'] ) ) ));
```

---

```
======================================
Round Summary

Target:          profiling-tool-for-wp
Version:         1.3.1
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
