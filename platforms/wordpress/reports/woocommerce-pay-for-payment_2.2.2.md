# Vulnerability Scan Report — `woocommerce-pay-for-payment` v2.2.2

- Generated: 2026-08-12 02:24:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `31d38a74efd4dc262803e11d4dbbcec4c596d9b0673f491f0d4bfc9a897fcaa2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `woocommerce-payforpayment.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woocommerce_pay4pay_rated`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax pay4payment_rated_ajax_handler() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-pay-for-payment
Version:         2.2.2
Finding:         broken_access_control via authed-ajax:woocommerce_pay4pay_rated
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_woocommerce_pay4pay_rated -> pay4payment_rated_ajax_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
