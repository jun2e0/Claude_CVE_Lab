# Vulnerability Scan Report — `dashboard-to-do-list` v2.0.0

- Generated: 2026-07-18 15:28:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `49cbe021f5555626257cdb2531057b2e88ced090cafc19abd3ee4825290c9a23`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/todo-widget.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ardtdw_update_items`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ardtdw_update_items() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dashboard-to-do-list
Version:         2.0.0
Finding:         broken_access_control via authed-ajax:ardtdw_update_items
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ardtdw_update_items -> ardtdw_update_items()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
