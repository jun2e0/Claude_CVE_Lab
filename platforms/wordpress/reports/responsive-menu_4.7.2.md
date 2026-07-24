# Vulnerability Scan Report — `responsive-menu` v4.7.2

- Generated: 2026-07-24 12:18:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `638b810583e0af37c8d5287b11e0da6492aa5ed8c9e56a2ebbb7c656e9161d3b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `v4.0.0/inc/classes/class-editor-manager.php:46` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rmp_save_mega_menu_item`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rmp_save_mega_menu_item() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `v4.0.0/inc/classes/class-plugin.php:58` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rmp_upgrade_admin_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax rmp_upgrade_pro_notice_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          responsive-menu
Version:         4.7.2
Finding:         broken_access_control via authed-ajax:rmp_save_mega_menu_item
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_rmp_save_mega_menu_item -> rmp_save_mega_menu_item()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
