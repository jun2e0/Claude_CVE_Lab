# Vulnerability Scan Report — `remove-powered-by-wp` v1.6.3

- Generated: 2026-08-12 01:15:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `72f01633a7430326fb2069177e0375348ec79eca9609b06cc20c86ab78775dbf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `remove-powered-by-wp.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_rpbw_notice_handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_notice_handler() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          remove-powered-by-wp
Version:         1.6.3
Finding:         broken_access_control via authed-ajax:dismiss_rpbw_notice_handler
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_rpbw_notice_handler -> ajax_notice_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
