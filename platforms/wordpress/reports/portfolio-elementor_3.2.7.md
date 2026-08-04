# Vulnerability Scan Report — `portfolio-elementor` v3.2.7

- Generated: 2026-08-04 06:43:03Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `948769e85e705b83c87ebfe9e0cb01beeca06c9c5d099d0c24fcdd87b9c2e257`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/Powerfolio_Feedback_Notice.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:elpt_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax elpt_dismiss_review_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          portfolio-elementor
Version:         3.2.7
Finding:         broken_access_control via authed-ajax:elpt_dismiss_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_elpt_dismiss_notice -> elpt_dismiss_review_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
