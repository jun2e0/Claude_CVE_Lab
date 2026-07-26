# Vulnerability Scan Report — `woo-quick-view` v1.1.4

- Generated: 2026-07-26 14:12:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `31cb63f0db6016195c3bd3a432ad73fca6744c177d458101752bdce621458f21`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `classes/class.frontend.php:21` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wcqv_get_product`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wcqv_get_product() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-quick-view
Version:         1.1.4
Finding:         broken_access_control via unauth-ajax:wcqv_get_product
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wcqv_get_product -> wcqv_get_product()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
