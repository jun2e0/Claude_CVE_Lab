# Vulnerability Scan Report — `display-environment-type` v1.6.0

- Generated: 2026-08-10 01:34:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `283adc1fe05d448a9cc6a1cfd0c918c8c7cfbbeff2d178b228262cfaf7fa0ef1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `classes/class-display-environment-type.php:412` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_dismiss_recommendation is [ANY-LOGGED-IN? | HIGH] with guard=det_dismiss_recommendation and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          display-environment-type
Version:         1.6.0
Finding:         broken_access_control via content / user write
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      \update_user_meta( $user_id, 'det_dismiss_recommendation', 1 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
