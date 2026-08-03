# Vulnerability Scan Report — `woocommerce-pdf-invoices-italian-add-on` v0.7.7.4

- Generated: 2026-08-03 07:52:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `32b66bd43fe97580d02c9d4e215e9bff4cb1bfb7d4397c86a4283f1848b6bc2e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class_wc_update_db.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcpdf_IT_update_db`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax update_db() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-pdf-invoices-italian-add-on
Version:         0.7.7.4
Finding:         broken_access_control via authed-ajax:wcpdf_IT_update_db
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wcpdf_IT_update_db -> update_db()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
