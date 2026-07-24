# Vulnerability Scan Report — `lws-hide-login` v2.2.5

- Generated: 2026-07-24 04:18:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ad0e1fdce74aeb794727f90b0a2876757f7157f19ddccdabba60185eac21cd94`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `lws-hide-login.php:197` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:lws_hl_donotask_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax lws_hl_do_not_ask() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          lws-hide-login
Version:         2.2.5
Finding:         broken_access_control via authed-ajax:lws_hl_donotask_ajax
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_lws_hl_donotask_ajax -> lws_hl_do_not_ask()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
