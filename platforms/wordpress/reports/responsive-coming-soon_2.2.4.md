# Vulnerability Scan Report — `responsive-coming-soon` v2.2.4

- Generated: 2026-08-11 01:57:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b5b0fe11fe0d4a6276adcb175f815acd4a0eb6220d57d0eff99845bc30233bee`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `functions/script.php:146` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsm_rcs_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsm_rcs_dismiss_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          responsive-coming-soon
Version:         2.2.4
Finding:         broken_access_control via authed-ajax:wpsm_rcs_dismiss_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpsm_rcs_dismiss_review -> wpsm_rcs_dismiss_review()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
