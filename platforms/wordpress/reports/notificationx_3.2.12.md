# Vulnerability Scan Report — `notificationx` v3.2.12

- Generated: 2026-07-24 03:18:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa55b832c5ec42e1e74afe71a29e5c7d0e26f205184d4edd6a7b8568f4a9dd9f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/MilestoneNotification.php:54` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:notificationx_mark_milestone_seen`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_mark_milestone_seen() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          notificationx
Version:         3.2.12
Finding:         broken_access_control via authed-ajax:notificationx_mark_milestone_seen
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_notificationx_mark_milestone_seen -> ajax_mark_milestone_seen()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
