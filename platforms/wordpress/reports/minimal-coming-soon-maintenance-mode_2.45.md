# Vulnerability Scan Report — `minimal-coming-soon-maintenance-mode` v2.45

- Generated: 2026-07-28 12:50:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7b06b3bfaab1ee2e32f91646c2be864b5684f8ed0258dc11b1a5b436509495ee`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `framework/admin/settings.php:282` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:csmm_dismiss_pointer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax csmm_dismiss_pointer_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          minimal-coming-soon-maintenance-mode
Version:         2.45
Finding:         broken_access_control via authed-ajax:csmm_dismiss_pointer
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_csmm_dismiss_pointer -> csmm_dismiss_pointer_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
