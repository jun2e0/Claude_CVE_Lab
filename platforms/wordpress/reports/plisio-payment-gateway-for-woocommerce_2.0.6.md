# Vulnerability Scan Report — `plisio-payment-gateway-for-woocommerce` v2.0.6

- Generated: 2026-08-20 11:55:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `98a6fcbb9af176eff9fe8b5e0af320f3454ab148c9b76547130388178d8e4324`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gateway-plisio.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_plisio`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler payment_callback() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/class-wc-gateway-plisio.php:255` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with != not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with != not hash_equals (HIGH) from UNSLASHED-REQUEST in verifyCallbackData - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          plisio-payment-gateway-for-woocommerce
Version:         2.0.6
Finding:         broken_access_control via unauth-wc-api:wc_gateway_plisio
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wc_gateway_plisio -> payment_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
