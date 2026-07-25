# Vulnerability Scan Report — `the-courier-guy` v5.5.2

- Generated: 2026-07-25 13:55:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `765de2bd8e2d71b9546e8b9277409d87b30909140bd6212cdfba826bc7213a84`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `Core/TCG_Plugin.php:79` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismissed_notice_handler`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_notice_handler() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          the-courier-guy
Version:         5.5.2
Finding:         broken_access_control via authed-ajax:dismissed_notice_handler
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismissed_notice_handler -> ajax_notice_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
