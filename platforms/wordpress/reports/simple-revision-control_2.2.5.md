# Vulnerability Scan Report — `simple-revision-control` v2.2.5

- Generated: 2026-07-26 03:00:32Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b7cd78df7831f378d40dc5968af80125517e29c0aa84cb1cc27403dc6216d4d0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/iworks/simple-revision-control/class-simple-revision-control.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:simple_revision_control_delete_revisions`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax action_ajax_delete_revisions() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          simple-revision-control
Version:         2.2.5
Finding:         broken_access_control via authed-ajax:simple_revision_control_delete_revisions
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_simple_revision_control_delete_revisions -> action_ajax_delete_revisions
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
