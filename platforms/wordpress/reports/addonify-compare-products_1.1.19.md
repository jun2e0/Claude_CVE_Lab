# Vulnerability Scan Report — `addonify-compare-products` v1.1.19

- Generated: 2026-07-25 15:16:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce0531f457d80b67819f15c3b2301b25eba535057197da779a736e0e44031562`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `public/class-addonify-compare-products-public.php:182` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:addonify_compare_products_search_products`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_products_search_callback() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          addonify-compare-products
Version:         1.1.19
Finding:         broken_access_control via unauth-ajax:addonify_compare_products_search_products
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      addonify_compare_products_search_products -> ajax_products_search_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
