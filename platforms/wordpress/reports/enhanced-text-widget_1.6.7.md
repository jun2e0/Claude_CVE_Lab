# Vulnerability Scan Report — `enhanced-text-widget` v1.6.7

- Generated: 2026-08-02 07:51:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `20517096f297e76efbb37c604e2a53a883aa491e34e1a3b3ed61a4dcb3e1e03c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `enhanced-text-widget.php:269` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:etw_hide_admin_notification`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax etw_hide_admin_notification_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          enhanced-text-widget
Version:         1.6.7
Finding:         broken_access_control via authed-ajax:etw_hide_admin_notification
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_etw_hide_admin_notification -> etw_hide_admin_notification_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
