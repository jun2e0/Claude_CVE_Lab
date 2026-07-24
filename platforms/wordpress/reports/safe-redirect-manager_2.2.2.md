# Vulnerability Scan Report — `safe-redirect-manager` v2.2.2

- Generated: 2026-07-24 08:29:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4faaf10f6bbf99d705872b71b6cf333460fb63a12523e2351de8e8fc44e3741d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/classes/class-srm-post-type.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:srm_validate_from_url`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax srm_validate_from_url() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          safe-redirect-manager
Version:         2.2.2
Finding:         broken_access_control via authed-ajax:srm_validate_from_url
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_srm_validate_from_url -> srm_validate_from_url()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
