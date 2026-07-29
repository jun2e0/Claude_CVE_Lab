# Vulnerability Scan Report — `refer-a-friend-for-woocommerce-by-wpgens` v1.3.6

- Generated: 2026-07-29 05:45:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bf6526a3a46a3ee7abb70b3f686e89d373f3c342adf75475d9872cfe2b3cfb2b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/gens-notifications.php:101` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_admin_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notification() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          refer-a-friend-for-woocommerce-by-wpgens
Version:         1.3.6
Finding:         broken_access_control via authed-ajax:dismiss_admin_notification
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_admin_notification -> dismiss_notification()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
