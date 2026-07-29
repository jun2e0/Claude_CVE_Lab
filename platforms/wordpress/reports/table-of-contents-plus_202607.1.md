# Vulnerability Scan Report — `table-of-contents-plus` v202607.1

- Generated: 2026-07-29 03:14:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e6f545f6732168cd625e3ea96ffd0f7ed0ed8d97ac5e2bbfeea16a06ce14005c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `app/Admin/Notices/Review.php:20` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:table-of-contents-plus-dismiss-review-plugin-cta`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismissNotice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          table-of-contents-plus
Version:         202607.1
Finding:         broken_access_control via authed-ajax:table-of-contents-plus-dismiss-review-plugin-cta
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_table-of-contents-plus-dismiss-review-plugin-cta -> dismissNotice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
