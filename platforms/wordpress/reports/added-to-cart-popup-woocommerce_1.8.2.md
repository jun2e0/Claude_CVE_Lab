# Vulnerability Scan Report — `added-to-cart-popup-woocommerce` v1.8.2

- Generated: 2026-09-03 07:54:59Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `20d6e5606d665cfb14d796faec55a70e8f6f13addd53979b425d4d12cbffe243`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-xoo-cp-core.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:xoo_cp_update_cart`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax xoo_cp_update_cart() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          added-to-cart-popup-woocommerce
Version:         1.8.2
Finding:         broken_access_control via authed-ajax:xoo_cp_update_cart
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_xoo_cp_update_cart -> xoo_cp_update_cart()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
