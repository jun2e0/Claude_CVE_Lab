# Vulnerability Scan Report — `sales-countdown-timer` v1.1.11

- Generated: 2026-07-27 11:34:35Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2430ca8eb90013b488103a8fec53ebe1d82e6913e2040e63e1c5ffb853642768`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:woo_sctr_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          sales-countdown-timer
Version:         1.1.11
Finding:         broken_access_control via authed-ajax:woo_sctr_save_settings
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_woo_sctr_save_settings -> save_settings()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
