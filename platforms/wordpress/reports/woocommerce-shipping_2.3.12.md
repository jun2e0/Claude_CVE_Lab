# Vulnerability Scan Report — `woocommerce-shipping` v2.3.12

- Generated: 2026-07-28 12:55:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f0cb6eec7ca53abbc31d7bfa9ef7ced36c978aaca2a49a962e3f9090bfab0634`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/ServiceData/ServicesErrorNotice.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcshipping_dismiss_services_error`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-shipping
Version:         2.3.12
Finding:         broken_access_control via authed-ajax:wcshipping_dismiss_services_error
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wcshipping_dismiss_services_error -> dismiss_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
