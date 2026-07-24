# Vulnerability Scan Report — `counter-number-showcase` v1.4.0

- Generated: 2026-07-24 04:45:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0e5ecf4929ed55e86fa016de82747e928bd9de09fafc348df5a6952ec7cfd4a7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/install/installation.php:94` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsm_cns_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsm_cns_dismiss_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          counter-number-showcase
Version:         1.4.0
Finding:         broken_access_control via authed-ajax:wpsm_cns_dismiss_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpsm_cns_dismiss_review -> wpsm_cns_dismiss_review()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
