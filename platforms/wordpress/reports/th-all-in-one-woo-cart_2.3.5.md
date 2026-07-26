# Vulnerability Scan Report — `th-all-in-one-woo-cart` v2.3.5

- Generated: 2026-07-26 12:35:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c34bc60ac6cb0b76d30b3bacc884c71f663941b5adfdca01ef10f07f4506013f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/taiowc.php:90` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:taiowc_ai_suggest`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler taiowc_ai_suggest_handler() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['taiowc_ai_suggest_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          th-all-in-one-woo-cart
Version:         2.3.5
Finding:         broken_access_control via unauth-ajax:taiowc_ai_suggest
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      taiowc_ai_suggest -> taiowc_ai_suggest_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
