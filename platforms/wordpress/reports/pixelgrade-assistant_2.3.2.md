# Vulnerability Scan Report — `pixelgrade-assistant` v2.3.2

- Generated: 2026-07-26 06:37:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8fd6fd59872ea4cfbf088ac78d2c36f1211e998bbf3180b4d84f9e8c06915f02`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `includes/account.php:1121` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/account.php
+++ b/includes/account.php
@@ -1121 +1121 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $result['redirect_url'], home_url() ) )
 wp_redirect( $result['redirect_url'] ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect -- External OAuth provider redirect.
```

---

```
======================================
Round Summary

Target:          pixelgrade-assistant
Version:         2.3.2
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect( $result['redirect_url'] ); // phpcs:ignore WordPress.Security.SafeR
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
