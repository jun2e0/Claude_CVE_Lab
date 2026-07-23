# Vulnerability Scan Report — `pojo-accessibility` v4.1.3

- Generated: 2026-07-23 01:35:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `edb038a9f0ef155ccfffaaff5e4c74f9b791118202d75fe74e3604664dc98a25`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `modules/core/components/pointers.php:47` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ea11y_pointer_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_pointers() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pojo-accessibility
Version:         4.1.3
Finding:         broken_access_control via authed-ajax:ea11y_pointer_dismissed
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ea11y_pointer_dismissed -> dismiss_pointers()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
