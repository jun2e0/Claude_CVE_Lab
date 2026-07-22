# Vulnerability Scan Report — `shopbuilder` v3.3.0

- Generated: 2026-07-22 08:51:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0f7801ea581a96a184b87e356d793f17e3c9ab664d1973679716803f665266c7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `app/Modules/AbandonedCartRecovery/CartActivity.php:147` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Modules/AbandonedCartRecovery/CartActivity.php
+++ b/app/Modules/AbandonedCartRecovery/CartActivity.php
@@ -147 +147 @@
+// FIX: json_decode($opened_data) OR unserialize($opened_data, ['allowed_classes' => false])
 $opened_data = maybe_unserialize( $opened_data );
```

### 🟡 DESERIALIZE — `app/Modules/AbandonedCartRecovery/CartActivity.php:404` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Modules/AbandonedCartRecovery/CartActivity.php
+++ b/app/Modules/AbandonedCartRecovery/CartActivity.php
@@ -404 +404 @@
+// FIX: json_decode($abandoned_cart) OR unserialize($abandoned_cart, ['allowed_classes' => false])
 $abandoned_cart = maybe_unserialize( $abandonment['cart_contents'] ?? [] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/BuilderController.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rtsb_select2_get_title`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler select2_ajax_get_posts_value_titles() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `app/Elementor/Helper/RenderHelpers.php:2043` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/Elementor/Helper/RenderHelpers.php
+++ b/app/Elementor/Helper/RenderHelpers.php
@@ -2043 +2043 @@
+				// FIX: esc_html( $active )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="rtsb-product-default-filters rtsb-reset<?php echo esc_attr( $active ); ?>">
```

---

```
======================================
Round Summary

Target:          shopbuilder
Version:         3.3.0
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      $opened_data = maybe_unserialize( $opened_data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
