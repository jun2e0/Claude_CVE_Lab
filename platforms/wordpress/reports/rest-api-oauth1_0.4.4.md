# Vulnerability Scan Report — `rest-api-oauth1` v0.4.4

- Generated: 2026-08-04 00:52:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8875aa3ff7c61cdcab460e7bb2238da6eee52aef911ddc5107bf854f74209890`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `admin.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/admin.php
+++ b/admin.php
@@ -114 +114 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 wp_redirect( $redirect );
```

---

```
======================================
Round Summary

Target:          rest-api-oauth1
Version:         0.4.4
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect( $redirect );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
