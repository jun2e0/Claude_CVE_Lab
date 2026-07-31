# Vulnerability Scan Report — `disable-json-api` v1.8

- Generated: 2026-07-31 04:02:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `06a3e1348f4d511a4831c74fca1a350cfaedf7aa0d86076362de9f895ffdd0a3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `admin.php:26` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -26 +26 @@
+        // FIX: esc_html( $role )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="role" value="<?php echo esc_attr( $role ); ?>">
```

---

```
======================================
Round Summary

Target:          disable-json-api
Version:         1.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
