# Vulnerability Scan Report — `paygate-payweb-for-woocommerce` v1.7.1

- Generated: 2026-12-10 08:29:56Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a2cd94c4d3fe0d48e8dff2e40e2284738b470a898bcccbef3a572a1858c4f140`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🧭 sweep_review | 2 |

## Findings (candidates / confirmed)

### 🧭 BROKEN_ACCESS_CONTROL — `classes\WC_Gateway_PayGate.php:443` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `woocommerce_api_wc_gateway_paygate_redirect -> check_paygate_response`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point woocommerce_api_wc_gateway_paygate_redirect reaches check_paygate_response() with NO authorization guard, and that path touches vaultCard() -> credential meta. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `classes\WC_Gateway_PayGate.php:452` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `woocommerce_api_wc_gateway_paygate_notify -> check_paygate_notify_response`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point woocommerce_api_wc_gateway_paygate_notify reaches check_paygate_notify_response() with NO authorization guard, and that path touches vaultCard() -> credential meta. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          paygate-payweb-for-woocommerce
Version:         1.7.1
Finding:         broken_access_control via woocommerce_api_wc_gateway_paygate_redirect -> check_paygate_response
Status:          sweep_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
