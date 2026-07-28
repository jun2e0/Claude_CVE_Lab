# Vulnerability Scan Report — `product-enquiry-for-woocommerce` v3.2.5.3

- Generated: 2026-07-28 11:08:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `983090858ba483b9774df9e17df12c89c25b409c91858c65e3d0c2ae76bc6504`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-pe-admin-settings.php:63` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pe_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pe_notice_dismissed() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          product-enquiry-for-woocommerce
Version:         3.2.5.3
Finding:         broken_access_control via authed-ajax:pe_notice_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_pe_notice_dismiss -> pe_notice_dismissed()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
