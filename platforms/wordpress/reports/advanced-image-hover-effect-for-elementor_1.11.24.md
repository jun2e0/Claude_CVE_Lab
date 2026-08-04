# Vulnerability Scan Report — `advanced-image-hover-effect-for-elementor` v1.11.24

- Generated: 2026-08-04 04:50:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9b3d23e2525d57f603eb0ec3a7c933e3810bb8c3d9a35b71fdaaa1e383790eb0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `advanced-image-hover-effect-for-elementor.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:aihee_top_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax aihee_top_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          advanced-image-hover-effect-for-elementor
Version:         1.11.24
Finding:         broken_access_control via authed-ajax:aihee_top_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_aihee_top_notice -> aihee_top_notice_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
