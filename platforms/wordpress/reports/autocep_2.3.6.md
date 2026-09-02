# Vulnerability Scan Report — `autocep` v2.3.6

- Generated: 2026-09-02 01:56:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f2799945202405f97c6879850836e9e9fcaf9c0fdc1ba10d5131773c81597fb0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-autocep-shipping.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:autocep_calc_shipping_product`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_calc_shipping_product() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-autocep-shipping.php:431` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_calc_shipping_cart is [NO-GUARD | HIGH] with guard=wp_ajax_autocep_calc_shipping_cart,wp_ajax_nopriv_autocep_calc_shipping_cart and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/class-autocep-shipping.php:420` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_calc_shipping_checkout is [NO-GUARD | HIGH] with guard=wp_ajax_autocep_calc_shipping_checkout,wp_ajax_nopriv_autocep_calc_shipping_checkout and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-autocep-shipping.php:263` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-autocep-shipping.php
+++ b/includes/class-autocep-shipping.php
@@ -263 +263 @@
+        // FIX: esc_html( $contexto )   /* or esc_attr / wp_kses_post depending on context */
         <div class="autocep-shipping-box autocep-shipping-box--<?php echo esc_attr($contexto); ?>">
```

---

```
======================================
Round Summary

Target:          autocep
Version:         2.3.6
Finding:         broken_access_control via unauth-ajax:autocep_calc_shipping_product
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      autocep_calc_shipping_product -> ajax_calc_shipping_product()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
