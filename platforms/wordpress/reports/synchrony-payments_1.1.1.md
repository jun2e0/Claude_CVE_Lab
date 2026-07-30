# Vulnerability Scan Report — `synchrony-payments` v1.1.1

- Generated: 2026-07-30 00:02:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a5ec5e540c57ce697b9c83ac732a66ac88dca872c2f61e0356227a84c8659b1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/gateway/class-synchrony-custom-order.php:197` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:place_custom_order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler place_custom_order() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          synchrony-payments
Version:         1.1.1
Finding:         broken_access_control via unauth-ajax:place_custom_order
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      place_custom_order -> place_custom_order()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
