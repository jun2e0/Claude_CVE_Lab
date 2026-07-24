# Vulnerability Scan Report — `piotnet-addons-for-elementor` v2.4.37

- Generated: 2026-07-24 03:18:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `393d1ee669e105348a455032e820a8fed0b97c8a27fd82e506f11b41298e645c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/ajax-posts-list.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:pafe_posts_list`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler pafe_posts_list() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['pafe_free_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/ajax-product-tab.php:7` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:pafe_product_tabs`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler pafe_product_tabs() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['pafe_free_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          piotnet-addons-for-elementor
Version:         2.4.37
Finding:         broken_access_control via unauth-ajax:pafe_posts_list
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      pafe_posts_list -> pafe_posts_list()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
