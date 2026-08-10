# Vulnerability Scan Report — `range-slider-addon-for-gravity-forms` v1.1.8

- Generated: 2026-08-10 00:36:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `149858b27a6635b6911580f2fad23268f0f4627e4d0f77791a9efdee9e572992`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-menu.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rs_review_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rs_review_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          range-slider-addon-for-gravity-forms
Version:         1.1.8
Finding:         broken_access_control via authed-ajax:rs_review_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_rs_review_dismiss -> rs_review_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
