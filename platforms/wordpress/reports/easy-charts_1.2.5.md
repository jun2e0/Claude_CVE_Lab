# Vulnerability Scan Report — `easy-charts` v1.2.5

- Generated: 2026-08-10 04:18:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0032db699a36f4a286ebc5de7a643863922e69665613424b640df5b9b5caed1e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-easy-charts-admin.php:203` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:easy_charts_save_chart_data`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax easy_charts_save_chart_data_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          easy-charts
Version:         1.2.5
Finding:         broken_access_control via authed-ajax:easy_charts_save_chart_data
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_easy_charts_save_chart_data -> easy_charts_save_chart_data_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
