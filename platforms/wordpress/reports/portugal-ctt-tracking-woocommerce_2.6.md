# Vulnerability Scan Report — `portugal-ctt-tracking-woocommerce` v2.6

- Generated: 2026-08-23 10:17:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3c0638ead49e4e57e09fb87d2c00bb4eaf2d6301ec778675bf73e65d95780668`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `webdados-portuguese-postcodes-nag/webdados-portuguese-postcodes-nag.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dismiss_webdados_portuguese_postcodes_nag`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax dismiss_webdados_portuguese_postcodes_nag() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `webdados-portuguese-postcodes-nag/webdados-portuguese-postcodes-nag.php:74` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_webdados_portuguese_postcodes_nag is [NO-GUARD | HIGH] with guard=wp_ajax_dismiss_webdados_portuguese_postcodes_nag and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          portugal-ctt-tracking-woocommerce
Version:         2.6
Finding:         broken_access_control via authed-ajax:dismiss_webdados_portuguese_postcodes_nag
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_dismiss_webdados_portuguese_postcodes_nag -> dismiss_webdados_portuguese
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
