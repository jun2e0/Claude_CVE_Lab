# Vulnerability Scan Report — `ean-for-woocommerce` v5.5.9

- Generated: 2026-07-22 09:52:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0aa576665c3b48de251cf2c9ecf6d2837f9e20b5b1e2b4d0921578d4fb5efefe`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wpfactory-wc-ean-edit.php:100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpfactory_wc_ean_generate_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax generate_button_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ean-for-woocommerce
Version:         5.5.9
Finding:         broken_access_control via authed-ajax:wpfactory_wc_ean_generate_ajax
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpfactory_wc_ean_generate_ajax -> generate_button_ajax()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
