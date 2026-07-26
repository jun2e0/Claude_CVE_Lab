# Vulnerability Scan Report — `zoloblocks` v2.7.8

- Generated: 2026-07-26 08:33:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d11678013977ebdea14488652610a3160413eefd1e2e0a9181ce9fd1920eb096`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `includes/Classes/Maintenance.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Classes/Maintenance.php
+++ b/includes/Classes/Maintenance.php
@@ -47 +47 @@
+                // FIX: strip CR/LF and sanitize before header( $_GET['private_link'] )
                 setcookie('private_link', sanitize_text_field(wp_unslash($_GET['private_link'])), time() + 60 * 60 * 24 * 90, '/'); //phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

---

```
======================================
Round Summary

Target:          zoloblocks
Version:         2.7.8
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
