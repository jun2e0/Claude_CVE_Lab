# Vulnerability Scan Report — `newsletter-block-by-gutena` v1.1.6

- Generated: 2026-08-03 07:53:24Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `33102c791f3ddb323a6a052f01ecde0cd648bda58d36de6c995c48b682657d51`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `newsletter-block-gutena.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:gutena_subscribe_newsletter`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler subscription() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['gutena_newsletter'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          newsletter-block-by-gutena
Version:         1.1.6
Finding:         broken_access_control via unauth-ajax:gutena_subscribe_newsletter
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      gutena_subscribe_newsletter -> subscription()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
