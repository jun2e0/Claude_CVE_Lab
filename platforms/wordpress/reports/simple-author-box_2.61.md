# Vulnerability Scan Report — `simple-author-box` v2.61

- Generated: 2026-07-28 12:49:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fd31b1fcf311fdcb6ad08317e5ed3efb7704af6e97be74b5c80867b4ceec7068`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-simple-author-box.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sab_dismiss_pointer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_pointer_ajax() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-author-box
Version:         2.61
Finding:         broken_access_control via authed-ajax:sab_dismiss_pointer
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_sab_dismiss_pointer -> dismiss_pointer_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
