# Vulnerability Scan Report — `wptelegram-login` v1.11.16

- Generated: 2026-08-03 07:45:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `43a005fa63cc346145101663d152c962e8d03ac51d43f93d89e6f97d667b9041`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |

## Findings (candidates / confirmed)

### 🟢 AUTH_BYPASS — `shared/LoginHandler.php:105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_set_current_user`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. AUTH_BYPASS candidate via dataflow [multi-hop]: taint reaches wp_set_current_user

**Suggested fix (diff):**

```diff
--- a/shared/LoginHandler.php
+++ b/shared/LoginHandler.php
@@ -105 +105 @@
+// FIX: compare secrets with hash_equals() (never == / !=), and never call wp_set_auth_cookie() on a path the request itself can choose the user for
 $user = wp_set_current_user( $wp_user_id );
```

---

```
======================================
Round Summary

Target:          wptelegram-login
Version:         1.11.16
Finding:         auth_bypass via wp_set_current_user
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $user = wp_set_current_user( $wp_user_id );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
