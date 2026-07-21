# Vulnerability Scan Report — `category-ajax-filter` v2.8.5.1

- Generated: 2026-07-20 16:33:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e426537fc4f1e6cb4f5767424d1108654a6e46e339bff2c08a178cdb2055774e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions.php:106` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:get_filter_posts`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler get_filter_posts() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['tc_caf_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          category-ajax-filter
Version:         2.8.5.1
Finding:         broken_access_control via unauth-ajax:get_filter_posts
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      get_filter_posts -> get_filter_posts()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
