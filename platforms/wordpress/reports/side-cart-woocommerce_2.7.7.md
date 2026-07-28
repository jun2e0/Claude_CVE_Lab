# Vulnerability Scan Report — `side-cart-woocommerce` v2.7.7

- Generated: 2026-07-28 01:01:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d255f40a0fc7d05f456e044e4c8fb9867ff96b3fba4f416e66fd48dd8e07cb3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-xoo-wsc-admin-settings.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:xoo_wsc_el_install`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax install_loginpopup() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          side-cart-woocommerce
Version:         2.7.7
Finding:         broken_access_control via authed-ajax:xoo_wsc_el_install
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_xoo_wsc_el_install -> install_loginpopup()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
