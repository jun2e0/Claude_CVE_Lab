# Vulnerability Scan Report — `cart-lift` v3.1.57

- Generated: 2026-07-29 06:54:31Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `eaf662ff5e45a28d8dcb5de81ada5c3d13e68139999fdf24caf2795bd784e5c6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/partials/cart-lift-carts-tab.php:43` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/cart-lift-carts-tab.php
+++ b/admin/partials/cart-lift-carts-tab.php
@@ -43 +43 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 printf( "<option %s value='%s'>%s</option>\n",
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-cart-lift-sales-notification-bar.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cart_lift_sales_notification_notice`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler cart_lift_sales_notification_notice() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rex-cart-lift-global-security'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-cart-lift-sales-notification-bar.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:cart_lift_sales_notification_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax cart_lift_sales_notification_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-cart-lift.php:223` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cl_get_products`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'cl_get_products' -> Cart_Lift_Ajax() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-cart-lift.php:227` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:cl_get_categories`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'cl_get_categories' -> Cart_Lift_Ajax() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          cart-lift
Version:         3.1.57
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      printf( "<option %s value='%s'>%s</option>\n",
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
