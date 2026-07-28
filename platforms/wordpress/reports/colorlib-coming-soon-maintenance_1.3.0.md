# Vulnerability Scan Report — `colorlib-coming-soon-maintenance` v1.3.0

- Generated: 2026-07-28 01:03:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `928b86a931442f3df281b9f3187c0dfaa0431ef6237e29c6a68b76cdc25ef80f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `colorlib-coming-soon-and-maintenance-mode.php:899` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ccsm-ga-notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ccsm_ajax_dismiss_ga() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          colorlib-coming-soon-maintenance
Version:         1.3.0
Finding:         broken_access_control via authed-ajax:ccsm-ga-notice_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ccsm-ga-notice_dismiss -> ccsm_ajax_dismiss_ga()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
