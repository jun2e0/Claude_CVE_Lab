# Vulnerability Scan Report — `wpzoom-portfolio` v1.4.31

- Generated: 2026-07-24 04:44:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4670361219b01f8b9d45724d15c1affc361ca5c595cb175ae74a19006380eceb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class-wpzoom-portfolio-settings-page.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpzoom_reset_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax reset_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpzoom-portfolio
Version:         1.4.31
Finding:         broken_access_control via authed-ajax:wpzoom_reset_settings
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_wpzoom_reset_settings -> reset_settings()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
