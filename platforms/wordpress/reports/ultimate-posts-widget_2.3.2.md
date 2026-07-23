# Vulnerability Scan Report — `ultimate-posts-widget` v2.3.2

- Generated: 2026-07-23 13:39:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c1ed291996fc3df7006475b27f65adf0eb4c22ad7e1258d8b2d724b0023722eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ultimate-posts-widget.php:809` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:upw_hide_admin_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax upw_hide_admin_notification_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ultimate-posts-widget
Version:         2.3.2
Finding:         broken_access_control via authed-ajax:upw_hide_admin_notification
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_upw_hide_admin_notification -> upw_hide_admin_notification_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
