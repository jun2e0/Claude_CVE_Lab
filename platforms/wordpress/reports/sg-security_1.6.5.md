# Vulnerability Scan Report — `sg-security` v1.6.5

- Generated: 2026-07-22 11:27:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5ee2f84659018cf59d0bf563c3a06dca7f7733cd4f8ecc55bf8255a917c3475d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `core/Custom_Login_Url/Custom_Login_Url.php:193` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/core/Custom_Login_Url/Custom_Login_Url.php
+++ b/core/Custom_Login_Url/Custom_Login_Url.php
@@ -193 +193 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 wp_redirect( $url );
```

---

```
======================================
Round Summary

Target:          sg-security
Version:         1.6.5
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect( $url );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
