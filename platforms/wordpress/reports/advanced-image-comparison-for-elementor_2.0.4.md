# Vulnerability Scan Report — `advanced-image-comparison-for-elementor` v2.0.4

- Generated: 2026-08-18 02:21:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3033ab3bd99e93b2e7ae13f51daaf699323e9ee672a550ad37d02e488eb95594`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `advanced-image-comparison-for-elementor.php:177` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler aic_notice_dismissed is [ANY-LOGGED-IN? | HIGH] with guard=aic_dismiss_notice_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          advanced-image-comparison-for-elementor
Version:         2.0.4
Finding:         broken_access_control via content / user write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_user_meta($user_id, 'aic-notice-dismissed', 'deactive');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
