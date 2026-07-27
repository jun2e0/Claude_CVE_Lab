# Vulnerability Scan Report — `woocommerce-easy-booking-system` v3.5.1

- Generated: 2026-07-27 02:47:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d27a7a9217be811a10afec122125603ae17b4614e8c83ba047527ae6492a26cc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/class-wceb-admin-ajax.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wceb_hide_admin_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_admin_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-easy-booking-system
Version:         3.5.1
Finding:         broken_access_control via authed-ajax:wceb_hide_admin_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wceb_hide_admin_notice -> hide_admin_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
