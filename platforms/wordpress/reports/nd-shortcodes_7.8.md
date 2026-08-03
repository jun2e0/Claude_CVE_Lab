# Vulnerability Scan Report — `nd-shortcodes` v7.8

- Generated: 2026-08-03 02:40:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `39ba1585dff1af8cf71226348355ed7063ada43c22be8a3d6456bdb8cf3b11d7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `shortcodes/custom/post-search/index.php:323` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:nd_options_get_search_results_php_function`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler nd_options_get_search_results_php_function() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['nd_options_get_search_results_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          nd-shortcodes
Version:         7.8
Finding:         broken_access_control via unauth-ajax:nd_options_get_search_results_php_function
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      nd_options_get_search_results_php_function -> nd_options_get_search_results_php_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
