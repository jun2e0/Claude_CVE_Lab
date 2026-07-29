# Vulnerability Scan Report — `tiktok-for-business` v1.4.0

- Generated: 2026-07-29 08:19:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `54fc7333bb36a23c5571372a2ff92e6a397557ee6be97f9ae3be929947005eaa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `pixel/Tt4b_Pixel_Class.php:718` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/pixel/Tt4b_Pixel_Class.php
+++ b/pixel/Tt4b_Pixel_Class.php
@@ -718 +718 @@
+			// FIX: strip CR/LF and sanitize before header( $_GET['ttclid'] )
 			setcookie( self::TTCLID_COOKIE, sanitize_text_field( $_GET['ttclid'] ), time() + 30 * 86400, '/' );
```

---

```
======================================
Round Summary

Target:          tiktok-for-business
Version:         1.4.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
