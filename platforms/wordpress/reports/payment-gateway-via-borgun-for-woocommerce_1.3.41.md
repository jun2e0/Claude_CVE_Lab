# Vulnerability Scan Report — `payment-gateway-via-borgun-for-woocommerce` v1.3.41

- Generated: 2026-08-20 23:56:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c8eeae3a1450fc5f36987b0d728cd0647dc358ac318ecfd058a187b37648aa9f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gateway-borgun.php:172` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_borgun`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler handle_webhook_callback() writes option/meta/user/post (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          payment-gateway-via-borgun-for-woocommerce
Version:         1.3.41
Finding:         broken_access_control via unauth-wc-api:wc_gateway_borgun
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wc_gateway_borgun -> handle_webhook_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
