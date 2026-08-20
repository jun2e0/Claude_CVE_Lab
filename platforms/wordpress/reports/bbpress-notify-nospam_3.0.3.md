# Vulnerability Scan Report — `bbpress-notify-nospam` v3.0.3

- Generated: 2026-08-20 07:32:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0724bd1a3a368f82484c27122ccbcbeeb05af1a7e35036b72298722447f73ffb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/controller/class-bbpress-notify-nospam-controller-admin-notices.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bbpnns-notice-handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_notice_dismissal() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bbpress-notify-nospam
Version:         3.0.3
Finding:         broken_access_control via authed-ajax:bbpnns-notice-handler
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_bbpnns-notice-handler -> handle_notice_dismissal()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
