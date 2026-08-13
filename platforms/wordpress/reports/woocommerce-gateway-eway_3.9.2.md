# Vulnerability Scan Report — `woocommerce-gateway-eway` v3.9.2

- Generated: 2026-08-13 22:27:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eeeb6bacadfe338ea60bfaaa5ebb959c6d66bdc88774f09861606dbe15824506`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gateway-eway.php:138` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:wc_gateway_eway`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler response_listener() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woocommerce-gateway-eway
Version:         3.9.2
Finding:         broken_access_control via unauth-wc-api:wc_gateway_eway
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wc_gateway_eway -> response_listener()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
