# Vulnerability Scan Report — `flexible-invoices` v6.2.23

- Generated: 2026-07-23 10:41:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9d15dcddcaa9ea3516a3c3c356cf1996021a039a46a38acf6003954f56856a65`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/Addons/Filters/AdvancedFiltersAddon.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:close_addon_filters`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax close_addon_filters_action() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          flexible-invoices
Version:         6.2.23
Finding:         broken_access_control via authed-ajax:close_addon_filters
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_close_addon_filters -> close_addon_filters_action()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
