# Vulnerability Scan Report — `advanced-testimonial-carousel-for-elementor` v3.1.2

- Generated: 2026-08-18 00:25:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `807b3d05a0a88e4d5a0fcc1b53b69c42c425601de572d38a50c104a61d27acbd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `advanced-testimonial-carousel-for-elementor.php:363` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler atc_notice_dismissed is [ANY-LOGGED-IN? | HIGH] with guard=atc_dismiss_notice_nonce and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          advanced-testimonial-carousel-for-elementor
Version:         3.1.2
Finding:         broken_access_control via content / user write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      update_user_meta($user_id, 'atc-notice-dismissed', 'deactive');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
