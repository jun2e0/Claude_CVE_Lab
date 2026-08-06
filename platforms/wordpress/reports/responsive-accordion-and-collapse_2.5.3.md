# Vulnerability Scan Report — `responsive-accordion-and-collapse` v2.5.3

- Generated: 2026-08-06 05:41:47Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a7e74382c64e8c2829121f75503d14b4bbd3542644a50b4bfc5fc011bf4ae2de`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `lib/installation/installation.php:330` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsm_acc_r_dismiss_review`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsm_acc_r_dismiss_review() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          responsive-accordion-and-collapse
Version:         2.5.3
Finding:         broken_access_control via authed-ajax:wpsm_acc_r_dismiss_review
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpsm_acc_r_dismiss_review -> wpsm_acc_r_dismiss_review()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
