# Vulnerability Scan Report — `cart-rest-api-for-woocommerce` v4.9.1

- Generated: 2026-07-25 06:21:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b482c0a43baff496e081ff29ce987a2bc14a2693bea447c9c74cd4bdcb0a5d6b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 7 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `includes/classes/class-cocart-session.php:218` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-cocart-session.php
+++ b/includes/classes/class-cocart-session.php
@@ -218 +218 @@
+// FIX: json_decode($new_cart['cart']) OR unserialize($new_cart['cart'], ['allowed_classes' => false])
 $new_cart['cart']                       = isset( $requested_cart['cart'] ) ? maybe_unserialize( $requested_cart['cart'] ) : array();
```

### 🟡 DESERIALIZE — `includes/classes/class-cocart-session.php:222` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-cocart-session.php
+++ b/includes/classes/class-cocart-session.php
@@ -222 +222 @@
+// FIX: json_decode($new_cart['coupon_discount_tax_totals']) OR unserialize($new_cart['coupon_discount_tax_totals'], ['allowed_classes' => false])
 $new_cart['coupon_discount_tax_totals'] = isset( $requested_cart['coupon_discount_tax_totals'] ) ? maybe_unserialize( $requested_cart['coupon_discount_tax_totals'] ) : null;
```

### 🟡 DESERIALIZE — `includes/classes/class-cocart-session.php:226` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-cocart-session.php
+++ b/includes/classes/class-cocart-session.php
@@ -226 +226 @@
+// FIX: json_decode($new_cart['chosen_shipping_methods']) OR unserialize($new_cart['chosen_shipping_methods'], ['allowed_classes' => false])
 $new_cart['chosen_shipping_methods'] = maybe_unserialize( $requested_cart['chosen_shipping_methods'] );
```

### 🟡 DESERIALIZE — `includes/classes/class-cocart-session.php:230` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-cocart-session.php
+++ b/includes/classes/class-cocart-session.php
@@ -230 +230 @@
+// FIX: json_decode($new_cart['cart_fees']) OR unserialize($new_cart['cart_fees'], ['allowed_classes' => false])
 $new_cart['cart_fees'] = maybe_unserialize( $requested_cart['cart_fees'] );
```

### 🟡 DESERIALIZE — `includes/classes/class-cocart-session.php:235` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-cocart-session.php
+++ b/includes/classes/class-cocart-session.php
@@ -235 +235 @@
+// FIX: json_decode($new_cart['cart_cached']) OR unserialize($new_cart['cart_cached'], ['allowed_classes' => false])
 $new_cart['cart_cached'] = maybe_unserialize( $requested_cart['cart_cached'] );
```

### 🟡 DESERIALIZE — `includes/classes/class-cocart-session.php:293` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-cocart-session.php
+++ b/includes/classes/class-cocart-session.php
@@ -293 +293 @@
+// FIX: json_decode($wc_session) OR unserialize($wc_session, ['allowed_classes' => false])
 $wc_session->set( 'cart', ! empty( $new_cart['cart'] ) ? maybe_unserialize( $new_cart['cart'] ) : array() );
```

### 🟡 DESERIALIZE — `includes/classes/class-cocart-session.php:297` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-cocart-session.php
+++ b/includes/classes/class-cocart-session.php
@@ -297 +297 @@
+// FIX: json_decode($wc_session) OR unserialize($wc_session, ['allowed_classes' => false])
 $wc_session->set( 'coupon_discount_tax_totals', ! empty( $new_cart['applied_coupons'] ) ? maybe_unserialize( $new_cart['coupon_discount_tax_totals'] ) : null );
```

## Cross-verified false positives

### ⚫ LFI — `includes/classes/rest-api/class-cocart-authentication.php:463` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/classes/rest-api/class-cocart-authentication.php
+++ b/includes/classes/rest-api/class-cocart-authentication.php
@@ -463 +463 @@
+					// FIX: use an allowlist; validate_file($raw_input) and restrict to a known base dir
 					$raw_input = file_get_contents( 'php://input' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

---

```
======================================
Round Summary

Target:          cart-rest-api-for-woocommerce
Version:         4.9.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      $new_cart['cart']                       = isset( $requested_cart['cart'] ) ? may
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
