# Vulnerability Scan Report — `remember-me-controls` v2.1

- Generated: 2026-08-04 04:52:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `90ab1d0cbd7b073eb17d37c2061a558f7d98f9152307f60a3f6c7b78a3c184b1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `remember-me-controls.php:200` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sidebar_login_process`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler compat_for_sidebar_login_ajax_handler() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          remember-me-controls
Version:         2.1
Finding:         broken_access_control via unauth-ajax:sidebar_login_process
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      sidebar_login_process -> compat_for_sidebar_login_ajax_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
