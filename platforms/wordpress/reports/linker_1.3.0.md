# Vulnerability Scan Report — `linker` v1.3.0

- Generated: 2026-07-19 08:00:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f580ed93b401bf655431edbb65ba2e9d040e376d9408742648715f2f5c1dc3a0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 OPEN_REDIRECT — `classes/class-linker-cpt.php:224` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/class-linker-cpt.php
+++ b/classes/class-linker-cpt.php
@@ -224 +224 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_url, home_url() ) )
 wp_redirect( $redirect_url, 301 );
```

---

```
======================================
Round Summary

Target:          linker
Version:         1.3.0
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_redirect( $redirect_url, 301 );
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
