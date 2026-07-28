# Vulnerability Scan Report — `woo-product-country-base-restrictions` v3.7.9

- Generated: 2026-07-28 05:08:02Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8943f0605316e4462d712814642c60f42db3025fb2218bdb1aca6ffd0ca4e828`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `include/admin-settings.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cbr_setting_form_update`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax cbr_setting_form_update_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-product-country-base-restrictions
Version:         3.7.9
Finding:         broken_access_control via authed-ajax:cbr_setting_form_update
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_cbr_setting_form_update -> cbr_setting_form_update_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
