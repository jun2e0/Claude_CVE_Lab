# Vulnerability Scan Report — `cookiez` v0.0.9

- Generated: 2026-08-04 00:53:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `db49c46628f94910fb42411b0d6897d1dae832d3fecac35317988badc1026f28`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `modules/core/components/pointers.php:65` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cookiez_pointer_dismissed`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_pointers() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cookiez
Version:         0.0.9
Finding:         broken_access_control via authed-ajax:cookiez_pointer_dismissed
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_cookiez_pointer_dismissed -> dismiss_pointers()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
