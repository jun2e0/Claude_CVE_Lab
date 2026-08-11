# Vulnerability Scan Report — `qty-increment-buttons-for-woocommerce` v2.7.5

- Generated: 2026-08-11 02:00:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b026bec2746f4a7095ca74964556a0efcfd14088baf785adc8b01eab3fa7168d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/qib-feedback-notice.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:qib_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax qib_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          qty-increment-buttons-for-woocommerce
Version:         2.7.5
Finding:         broken_access_control via authed-ajax:qib_notice_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_qib_notice_dismiss -> qib_notice_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
