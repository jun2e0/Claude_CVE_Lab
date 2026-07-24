# Vulnerability Scan Report — `wp-social-reviews` v4.3.1

- Generated: 2026-07-24 08:10:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c5b77396bbeafff1dce12b7e27dc6c4170f563f20dbca34bee6ffe5162157174`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `app/Services/Platforms/ImageOptimizationHandler.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpsr_resize_images`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler savePhotos() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpsr-ajax-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Services/Platforms/ReviewImageOptimizationHandler.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpsr_review_resize_images`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler savePhotos() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpsr-ajax-nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-social-reviews
Version:         4.3.1
Finding:         broken_access_control via unauth-ajax:wpsr_resize_images
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      wpsr_resize_images -> savePhotos()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
