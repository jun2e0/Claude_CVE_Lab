# Vulnerability Scan Report — `post-views-counter` v1.7.13

- Generated: 2026-07-24 15:57:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1ca49012e48b49f4882572e6d0ef734f204a80d927c13fee174b29ec1c940ef6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-dashboard.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pvc_dashboard_user_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax update_dashboard_user_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          post-views-counter
Version:         1.7.13
Finding:         broken_access_control via authed-ajax:pvc_dashboard_user_options
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_pvc_dashboard_user_options -> update_dashboard_user_options()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
