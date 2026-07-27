# Vulnerability Scan Report — `paytr-sanal-pos-woocommerce-iframe-api` v3.1.2

- Generated: 2026-07-26 23:52:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `801d01459ef9596bfc74803bc74ae42435fd9b2676294f2c735b6f37151581b4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `includes/class-paytr-log-viewer.php:867` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-paytr-log-viewer.php
+++ b/includes/class-paytr-log-viewer.php
@@ -867 +867 @@
+                        // FIX: esc_html( $_GET['nonce'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="hidden" name="nonce" value="<?php echo esc_attr($_GET['nonce']); ?>">
```

---

```
======================================
Round Summary

Target:          paytr-sanal-pos-woocommerce-iframe-api
Version:         3.1.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
