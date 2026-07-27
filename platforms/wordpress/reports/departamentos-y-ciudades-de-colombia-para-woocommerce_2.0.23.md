# Vulnerability Scan Report — `departamentos-y-ciudades-de-colombia-para-woocommerce` v2.0.23

- Generated: 2026-07-27 04:42:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ee71cfd352f2b7a4ad862d6b8d05c919a96f20712f543a56f18006812f43cebc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `departamentos-y-ciudades-de-colombia-para-woocommerce.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dcco_dismiss_promo_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dcco_dismiss_promo_notice_handler() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          departamentos-y-ciudades-de-colombia-para-woocommerce
Version:         2.0.23
Finding:         broken_access_control via authed-ajax:dcco_dismiss_promo_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dcco_dismiss_promo_notice -> dcco_dismiss_promo_notice_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
