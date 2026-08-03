# Vulnerability Scan Report — `ajax-login-and-registration-modal-popup` v2.26

- Generated: 2026-08-03 10:08:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `60944092a6272e2e9c6b8ef29b189fa4efb2606783cff34946168dd047740689`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 AUTH_BYPASS — `includes/class-ajax.php:114` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_signon`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_signon

**Suggested fix (diff):**

```diff
--- a/includes/class-ajax.php
+++ b/includes/class-ajax.php
@@ -114 +114 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 $user_signon = wp_signon( $info, $secure_cookie );
```

---

```
======================================
Round Summary

Target:          ajax-login-and-registration-modal-popup
Version:         2.26
Finding:         auth_bypass via wp_signon
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $user_signon = wp_signon( $info, $secure_cookie );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
