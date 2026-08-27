# Vulnerability Scan Report — `rootblox` v1.0.6

- Generated: 2026-08-27 13:46:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ecb27d251772c641e9b813b95866a1ede56372dd98e018270f73008236374873`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/functions.php:470` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rootblox_ajax_search_result`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler rootblox_ajax_search_result_handler() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rootblox_ajax_search'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          rootblox
Version:         1.0.6
Finding:         broken_access_control via unauth-ajax:rootblox_ajax_search_result
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      rootblox_ajax_search_result -> rootblox_ajax_search_result_handler()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
