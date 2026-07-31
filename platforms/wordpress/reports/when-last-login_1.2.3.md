# Vulnerability Scan Report — `when-last-login` v1.2.3

- Generated: 2026-07-31 03:04:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2d4342bd19f9c9f5286b0e6f61ae7a2adf56fbcf6572b309ec11fef3a100f2fd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `when-last-login.php:49` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wll_hide_subscription_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wll_hide_subscription_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          when-last-login
Version:         1.2.3
Finding:         broken_access_control via authed-ajax:wll_hide_subscription_notice
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wll_hide_subscription_notice -> wll_hide_subscription_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
