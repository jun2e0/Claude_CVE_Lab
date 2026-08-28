# Vulnerability Scan Report — `contentstudio` v1.4.1

- Generated: 2026-08-28 00:30:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6226803caa12e43b58b2407fab845b4f4f4c3edf8287abec31296bce23765be3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `contentstudio-plugin.php:189` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:add_cstu_api_key`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax add_cstu_api_key() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          contentstudio
Version:         1.4.1
Finding:         broken_access_control via authed-ajax:add_cstu_api_key
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_add_cstu_api_key -> add_cstu_api_key()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
