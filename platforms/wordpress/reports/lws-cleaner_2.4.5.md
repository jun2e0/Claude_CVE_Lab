# Vulnerability Scan Report — `lws-cleaner` v2.4.5

- Generated: 2026-08-02 08:57:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a1f832d50d9bfcedc35045a2b43d7fbf0410b6f54610b0e527a5c06a2418dc64`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `lws-cleaner.php:627` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_cleaner_donotask_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax lws_cleaner_do_not_ask() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          lws-cleaner
Version:         2.4.5
Finding:         broken_access_control via authed-ajax:lws_cleaner_donotask_ajax
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_lws_cleaner_donotask_ajax -> lws_cleaner_do_not_ask()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
