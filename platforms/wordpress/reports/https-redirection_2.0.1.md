# Vulnerability Scan Report — `https-redirection` v2.0.1

- Generated: 2026-07-28 14:39:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8de8df71cbe1bf2fad5f9448c5fffc923c1434018003786a86b1bda5bbb71c6a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/ehssl-admin-init.php:122` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ehssl_save_dashboard_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax handle_save_dashboard_sorting_order() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          https-redirection
Version:         2.0.1
Finding:         broken_access_control via authed-ajax:ehssl_save_dashboard_order
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_ehssl_save_dashboard_order -> handle_save_dashboard_sorting_order()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
