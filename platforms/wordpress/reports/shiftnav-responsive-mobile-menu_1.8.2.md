# Vulnerability Scan Report — `shiftnav-responsive-mobile-menu` v1.8.2

- Generated: 2026-08-12 01:37:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `83979f1d483ff691dea49ff99428e159f398f0b353902a573f300f4d9233651c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings.menu.php:428` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:shiftnav_save_menu_item`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax shiftnav_save_menu_item_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          shiftnav-responsive-mobile-menu
Version:         1.8.2
Finding:         broken_access_control via authed-ajax:shiftnav_save_menu_item
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_shiftnav_save_menu_item -> shiftnav_save_menu_item_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
