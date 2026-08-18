# Vulnerability Scan Report — `atec-cache-info` v1.8.38

- Generated: 2026-08-18 04:10:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `73501756f83aba1a4ddd1e985240990275c8a1db16cf60535778172153612f98`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `includes/ATEC/INIT.php:705` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_notice is [NO-GUARD | CRITICAL] with guard=wp_ajax_atec_admin_notice_dismiss and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          atec-cache-info
Version:         1.8.38
Finding:         broken_access_control via arbitrary option NAME
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      if (empty($arr)) delete_option($option_key);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
