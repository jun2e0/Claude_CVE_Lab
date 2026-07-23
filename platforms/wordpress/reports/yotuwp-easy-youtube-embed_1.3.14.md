# Vulnerability Scan Report — `yotuwp-easy-youtube-embed` v1.3.14

- Generated: 2026-07-23 04:15:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `510ac2efa2957022ee4db9f4746008feee7fd082dc302b3c3c988ce90dfd773f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `yotuwp.php:1191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/yotuwp.php
+++ b/yotuwp.php
@@ -1191 +1191 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['HTTP_REFERER'], home_url() ) )
 			wp_redirect( sanitize_url( $_SERVER['HTTP_REFERER'] ) );
```

---

```
======================================
Round Summary

Target:          yotuwp-easy-youtube-embed
Version:         1.3.14
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
