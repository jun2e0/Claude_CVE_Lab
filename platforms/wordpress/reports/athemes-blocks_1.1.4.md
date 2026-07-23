# Vulnerability Scan Report — `athemes-blocks` v1.1.4

- Generated: 2026-07-23 05:12:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d17e56673a6a76de3cbdeff95f0cbd5a55a8810691fdf6493e89862587ac7dad`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Admin/PluginDashboard/NotificationsSidebar.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:atb_dashboard_notifications_read`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_notifications_read_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          athemes-blocks
Version:         1.1.4
Finding:         broken_access_control via authed-ajax:atb_dashboard_notifications_read
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_atb_dashboard_notifications_read -> ajax_notifications_read_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
