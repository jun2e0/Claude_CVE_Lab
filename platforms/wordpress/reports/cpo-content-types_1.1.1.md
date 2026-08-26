# Vulnerability Scan Report — `cpo-content-types` v1.1.1

- Generated: 2026-08-26 22:35:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d58a1ee1e0b1096f60da496ee4d89b578cd92453af36ee6801dee6e3c9f9ec29`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-simple-custom-post-order.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update-menu-order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_menu_order() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cpo-content-types
Version:         1.1.1
Finding:         broken_access_control via authed-ajax:update-menu-order
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_update-menu-order -> update_menu_order()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
