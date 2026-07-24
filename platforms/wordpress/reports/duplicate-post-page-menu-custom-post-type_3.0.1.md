# Vulnerability Scan Report — `duplicate-post-page-menu-custom-post-type` v3.0.1

- Generated: 2026-07-24 06:40:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `10b26f90322b0fc3cac4ec727c97c7d1604bd9a69f3dd0f06ac64864587f82c5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `duplicate-post-page-menu-cpt.php:45` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ppmc_remove_rating`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ppmc_remove_rating() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          duplicate-post-page-menu-custom-post-type
Version:         3.0.1
Finding:         broken_access_control via authed-ajax:ppmc_remove_rating
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ppmc_remove_rating -> ppmc_remove_rating()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
