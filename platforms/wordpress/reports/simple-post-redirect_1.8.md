# Vulnerability Scan Report — `simple-post-redirect` v1.8

- Generated: 2026-07-26 14:09:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c2f0687d522ec0e15824cdf3e012a4aa57307a65a390673bbd94a7d0adaaa496`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `simple-post-redirect.php:124` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/simple-post-redirect.php
+++ b/simple-post-redirect.php
@@ -124 +124 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect($url, 301);
```

---

```
======================================
Round Summary

Target:          simple-post-redirect
Version:         1.8
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect($url, 301);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
