# Vulnerability Scan Report — `side-cart-woocommerce` v2.7.7

- Generated: 2026-07-31 07:19:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d255f40a0fc7d05f456e044e4c8fb9867ff96b3fba4f416e66fd48dd8e07cb3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ BROKEN_ACCESS_CONTROL — `admin/class-xoo-wsc-admin-settings.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:xoo_wsc_el_install`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax install_loginpopup() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          side-cart-woocommerce
Version:         2.7.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
