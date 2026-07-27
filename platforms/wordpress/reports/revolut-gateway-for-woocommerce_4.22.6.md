# Vulnerability Scan Report — `revolut-gateway-for-woocommerce` v4.22.6

- Generated: 2026-07-27 06:55:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `70af4a9c21a4ea123567df6b868e641a35e34eb2477980713ece4936f7f19ce1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-revolut-payment-ajax-controller.php:70` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wc_revolut_onboard_applepay_domain`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax wc_revolut_onboard_applepay_domain() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          revolut-gateway-for-woocommerce
Version:         4.22.6
Finding:         broken_access_control via authed-ajax:wc_revolut_onboard_applepay_domain
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wc_revolut_onboard_applepay_domain -> wc_revolut_onboard_applepay_domain
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
