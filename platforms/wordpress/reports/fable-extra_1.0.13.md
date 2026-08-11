# Vulnerability Scan Report — `fable-extra` v1.0.13

- Generated: 2026-08-11 05:09:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ce8dbcac2536aff47249cfec37622d57af425002c0ba8ee3753c7765053e70c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 4 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woo-features/fable-extra-product-search.php:252` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fable_extra_search_product`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler fable_extra_search_product() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fable_search_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woo-features/includes/compare/compare.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fable_extra_woocompare_update`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler fable_extra_woocompare_process_ajax() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woo-features/includes/wishlist/wishlist.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fable_extra_woowishlist_add`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler fable_extra_woowishlist_process_button_action() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fable_extra_woowishlist'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/woo-features/includes/wishlist/wishlist.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fable_extra_woowishlist_remove`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler fable_extra_woowishlist_process_remove_button_action() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fable_extra_woowishlist'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `inc/woo-features/includes/install.php:114` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $option reaches an unprepared query from STORED(2nd-order) in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          fable-extra
Version:         1.0.13
Finding:         broken_access_control via unauth-ajax:fable_extra_search_product
Status:          authz_review
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      fable_extra_search_product -> fable_extra_search_product()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
