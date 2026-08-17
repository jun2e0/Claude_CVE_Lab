# Vulnerability Scan Report — `dx-delete-attached-media` v2.0.6

- Generated: 2026-08-17 09:50:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d965cb4fd649b3672b5d94d26fb8ad8cbd366049beef3a0992f88e358ee669b1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `dx-delete-attached-media.php:353` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:add_to_base`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax add_to_base() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dx-delete-attached-media
Version:         2.0.6
Finding:         broken_access_control via authed-ajax:add_to_base
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_add_to_base -> add_to_base()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
