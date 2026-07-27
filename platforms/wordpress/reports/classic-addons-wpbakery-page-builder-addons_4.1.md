# Vulnerability Scan Report — `classic-addons-wpbakery-page-builder-addons` v4.1

- Generated: 2026-07-27 01:40:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `812206bd046b35f9880afe020a9f5c9e9ee8370ad7050cdfbf536a0746816c37`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/addons.class.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:caw_settings_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          classic-addons-wpbakery-page-builder-addons
Version:         4.1
Finding:         broken_access_control via authed-ajax:caw_settings_action
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_caw_settings_action -> save_settings()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
