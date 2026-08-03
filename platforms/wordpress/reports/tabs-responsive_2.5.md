# Vulnerability Scan Report — `tabs-responsive` v2.5

- Generated: 2026-08-03 04:23:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d8c718f8c77cf932fd6588f4b91d3aef840f0a32e2f2f16cac341dae5af91f86`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `ink/install/installation.php:161` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsm_tabs_r_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsm_tabs_r_dismiss_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          tabs-responsive
Version:         2.5
Finding:         broken_access_control via authed-ajax:wpsm_tabs_r_dismiss_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpsm_tabs_r_dismiss_review -> wpsm_tabs_r_dismiss_review()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
