# Vulnerability Scan Report — `freshchat` v2.3.4

- Generated: 2026-08-11 22:39:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `02a68fb708b18ed5cf000a3c155741f6f7bc449c0fb1eec45a8d389bf80bce21`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `freshchat.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update_restore_id`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax update_restore_id() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `freshchat.php:22` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_restore_id is [NO-GUARD | HIGH] with guard=wp_ajax_update_restore_id and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          freshchat
Version:         2.3.4
Finding:         broken_access_control via authed-ajax:update_restore_id
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_update_restore_id -> update_restore_id()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
