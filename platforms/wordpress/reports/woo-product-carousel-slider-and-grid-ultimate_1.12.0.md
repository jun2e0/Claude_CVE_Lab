# Vulnerability Scan Report — `woo-product-carousel-slider-and-grid-ultimate` v1.12.0

- Generated: 2026-08-03 10:23:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7054f61358c9e7e53ad102081b29da2e21701c91d3426af9160525cc21437d5b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/classes/class-shortcode.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ajax_quick_view`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_quick_view() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wcpcsu_quick_view_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          woo-product-carousel-slider-and-grid-ultimate
Version:         1.12.0
Finding:         broken_access_control via unauth-ajax:ajax_quick_view
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      ajax_quick_view -> ajax_quick_view()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
