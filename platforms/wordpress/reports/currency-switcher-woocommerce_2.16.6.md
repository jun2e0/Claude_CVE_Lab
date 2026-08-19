# Vulnerability Scan Report — `currency-switcher-woocommerce` v2.16.6

- Generated: 2026-08-19 10:17:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e99d95651b227d564753db0c676a312694a3c0c8ae36a643eaa1ccf78855933f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🔶 BROKEN_ACCESS_CONTROL — `includes/admin/settings/class-alg-wc-currency-switcher-settings-exchange-rates.php:43` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_exchange_rate_ajax is [NO-GUARD | READ-ONLY+SENSITIVE] with guard=wp_ajax_nopriv_ and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          currency-switcher-woocommerce
Version:         2.16.6
Finding:         broken_access_control via read-only
Status:          axis_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
