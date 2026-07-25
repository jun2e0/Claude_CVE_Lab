# Vulnerability Scan Report — `info-cards` v3.0.2

- Generated: 2026-07-25 16:42:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b2495e57993fd2b8230061761bad83ac620c54f1a99039a3ab08c1cd14c5f06`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/rootPlugin/inc/RestAPI.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:icbGetBlocks`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=rest-open; ownership/cap-guard=no. Authenticated ajax icbGetBlocks_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          info-cards
Version:         3.0.2
Finding:         broken_access_control via authed-ajax:icbGetBlocks
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_icbGetBlocks -> icbGetBlocks_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
