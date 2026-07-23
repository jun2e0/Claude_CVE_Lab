# Vulnerability Scan Report — `taxonomy-terms-order` v1.9.9.1

- Generated: 2026-07-23 01:36:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6eb3f115ce59580f13e37e4e85d27884a9e58a1ebacadc953c87c23169c9fe51`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `include/class.tto.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:update-taxonomy-order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax saveAjaxOrder() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          taxonomy-terms-order
Version:         1.9.9.1
Finding:         broken_access_control via authed-ajax:update-taxonomy-order
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wp_ajax_update-taxonomy-order -> saveAjaxOrder()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
