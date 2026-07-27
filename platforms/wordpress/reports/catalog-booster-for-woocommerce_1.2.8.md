# Vulnerability Scan Report — `catalog-booster-for-woocommerce` v1.2.8

- Generated: 2026-07-27 02:02:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `475e85394f1470c027f4c895a1fafb7830523e206db15e5c5736ae4f1feb96ec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/tooltips.php:225` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:implecode_wp_tooltip_dismiss_all`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax implecode_wp_tooltip_dismiss_all() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          catalog-booster-for-woocommerce
Version:         1.2.8
Finding:         broken_access_control via authed-ajax:implecode_wp_tooltip_dismiss_all
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_implecode_wp_tooltip_dismiss_all -> implecode_wp_tooltip_dismiss_all()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
