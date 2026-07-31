# Vulnerability Scan Report — `wpzoom-elementor-addons` v1.4.9

- Generated: 2026-07-31 14:10:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `81e5089d5561f0dd10b4d86ad387bde34dc7c57dc79117e392d5b65e859595ff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/wpzoom-elementor-ajax-posts-grid.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpz_posts_grid_load_more`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_post_grid_load_more() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpz_posts_grid_load_more'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wpzoom-elementor-addons
Version:         1.4.9
Finding:         broken_access_control via unauth-ajax:wpz_posts_grid_load_more
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      wpz_posts_grid_load_more -> ajax_post_grid_load_more()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
