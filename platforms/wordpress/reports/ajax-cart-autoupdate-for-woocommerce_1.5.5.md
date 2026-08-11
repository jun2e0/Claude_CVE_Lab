# Vulnerability Scan Report — `ajax-cart-autoupdate-for-woocommerce` v1.5.5

- Generated: 2026-08-11 01:20:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `28d0af5d904563b170622356af77ef6ce817bbd66b6fea86dfbd7272712f96ab`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/acau-feedback-notice.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:acau_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax acau_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ajax-cart-autoupdate-for-woocommerce
Version:         1.5.5
Finding:         broken_access_control via authed-ajax:acau_notice_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_acau_notice_dismiss -> acau_notice_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
