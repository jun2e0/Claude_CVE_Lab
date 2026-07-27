# Vulnerability Scan Report — `portugal-states-distritos-for-woocommerce` v5.2

- Generated: 2026-07-27 00:29:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `935f0761b045992b81ee1ef566aad8cdd4b9ebe7c3be247f330d44170a739a2c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `webdados_portuguese_postcodes_nag/webdados_portuguese_postcodes_nag.php:48` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_webdados_portuguese_postcodes_nag`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_webdados_portuguese_postcodes_nag() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          portugal-states-distritos-for-woocommerce
Version:         5.2
Finding:         broken_access_control via authed-ajax:dismiss_webdados_portuguese_postcodes_nag
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_webdados_portuguese_postcodes_nag -> dismiss_webdados_portuguese
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
