# Vulnerability Scan Report — `visma-pay-embedded-card-payment-gateway` v1.2.2

- Generated: 2026-09-18 07:48:42Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `810a5d525876c3bb16b2986eb16b8d957d49fc9e2de11dfda412ccd74b64d639`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `visma-pay-embedded-card-payment-gateway.php:120` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_visma_pay_embedded_card`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler check_visma_pay_embedded_card_response() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          visma-pay-embedded-card-payment-gateway
Version:         1.2.2
Finding:         broken_access_control via unauth-wc-api:wc_gateway_visma_pay_embedded_card
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wc_gateway_visma_pay_embedded_card -> check_visma_pay_embedded_card_response()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
