# Vulnerability Scan Report — `cacheability` v2.2.0

- Generated: 2026-10-05 22:34:55Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `adc65e67877349f2a1df1b3cc772b47ca8fe5830f86a290042af1c4b7724cc06`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `cacheability.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cacheability_dismiss_pro_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_pro_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cacheability
Version:         2.2.0
Finding:         broken_access_control via authed-ajax:cacheability_dismiss_pro_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_cacheability_dismiss_pro_notice -> dismiss_pro_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
