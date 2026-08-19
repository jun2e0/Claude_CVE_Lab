# Vulnerability Scan Report — `visma-pay-payment-gateway` v1.2.1

- Generated: 2026-08-19 14:47:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f2916b9e06eb0d7176e8003bbaaf8f4d8373c4e3d87914668a30e819b2a96c4a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `visma-pay-payment-gateway.php:116` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_visma_pay`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler check_visma_pay_response() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `visma-pay-payment-gateway.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in init_visma_pay_gateway (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          visma-pay-payment-gateway
Version:         1.2.1
Finding:         broken_access_control via unauth-wc-api:wc_gateway_visma_pay
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wc_gateway_visma_pay -> check_visma_pay_response()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
