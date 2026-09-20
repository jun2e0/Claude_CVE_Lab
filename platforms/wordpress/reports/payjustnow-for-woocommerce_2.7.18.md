# Vulnerability Scan Report — `payjustnow-for-woocommerce` v2.7.18

- Generated: 2026-09-20 03:18:56Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `97c7fa6b9cc3f0a5bda344be28bdc59f3788bf8382cbfdc1274e9a9971fd6621`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/payjustnow.class.php:182` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_payjustnow`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler callback_handler() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          payjustnow-for-woocommerce
Version:         2.7.18
Finding:         broken_access_control via unauth-wc-api:wc_gateway_payjustnow
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wc_gateway_payjustnow -> callback_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
