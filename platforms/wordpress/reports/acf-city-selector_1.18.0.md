# Vulnerability Scan Report — `acf-city-selector` v1.18.0

- Generated: 2026-07-30 01:34:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `603b828ccbf9f71fbeb04018e9ec7d948a00fc485a1957a4fa5cdb982798b868`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `inc/form-handling.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/form-handling.php
+++ b/inc/form-handling.php
@@ -15 +15 @@
+                    // FIX: sanitize_file_name( basename( $_FILES[ 'acfcs_csv_upload' ] ) ) + base-dir containment check
                     if ( copy( sanitize_text_field( $_FILES[ 'acfcs_csv_upload' ][ 'tmp_name' ] ), $local_file_path ) ) {
```

---

```
======================================
Round Summary

Target:          acf-city-selector
Version:         1.18.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
