# Vulnerability Scan Report — `leadinfo` v2.1.4

- Generated: 2026-07-23 13:36:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e63ffb40d4e10fca9939241c1cd7f96f9bd91eb37fcfaf081f1e67e22951e16e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `leadinfo.class.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/leadinfo.class.php
+++ b/leadinfo.class.php
@@ -42 +42 @@
+                // FIX: esc_html( $leadinfo_id )   /* or esc_attr / wp_kses_post depending on context */
                 }(window, document, "script", "https://cdn.leadinfo.net/ping.js", "leadinfo", "<?php echo esc_js($leadinfo_id); ?>")); </script>
```

---

```
======================================
Round Summary

Target:          leadinfo
Version:         2.1.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
