# Vulnerability Scan Report — `pixel-manager-for-woocommerce` v2.2.1

- Generated: 2026-07-27 09:55:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9cab9c0b215f462fb33265000059eaa29556b1749c66b1c9e00e9c062efebece`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/helper/ajax/class-pmw-ajax-helper.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pmw_clean_debug_logs`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax pmw_clean_debug_logs() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          pixel-manager-for-woocommerce
Version:         2.2.1
Finding:         broken_access_control via authed-ajax:pmw_clean_debug_logs
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_pmw_clean_debug_logs -> pmw_clean_debug_logs()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
