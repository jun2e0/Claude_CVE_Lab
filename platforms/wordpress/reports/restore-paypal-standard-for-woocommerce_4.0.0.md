# Vulnerability Scan Report — `restore-paypal-standard-for-woocommerce` v4.0.0

- Generated: 2026-08-11 09:03:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b7524e4405ddf7ed67b4f681e54d136a6b4256aab2b1e8a058ecbce677a65c19`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 15 |
| 🟣 authz_review | 7 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 7 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/paypal-commerce/ajax-handlers.php:618` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/paypal-commerce/ajax-handlers.php
+++ b/includes/paypal-commerce/ajax-handlers.php
@@ -618 +618 @@
+    // FIX: esc_html( $payment_data )   /* or esc_attr / wp_kses_post depending on context */
     WC_Gateway_PayPal_Commerce::log( 'Payment data: ' . print_r( $payment_data, true ) );
```

### 🔵 OPTIONS_WRITE — `includes/paypal-commerce/ajax-handlers.php:113` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/paypal-commerce/ajax-handlers.php
+++ b/includes/paypal-commerce/ajax-handlers.php
@@ -113 +113 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     $gateway->update_option( 'testmode', $env === 'sandbox' ? 'yes' : 'no' );
```

### ⚪ RCE — `includes/paypal-standard/paypal-standard-ipn-handler.php:123` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/paypal-standard/paypal-standard-ipn-handler.php
+++ b/includes/paypal-standard/paypal-standard-ipn-handler.php
@@ -123 +123 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
                 call_user_func( array( $this, 'payment_status_' . $posted['payment_status'] ), $order, $posted );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/migration.php:577` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rpsfw_dismiss_migration_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax rpsfw_handle_dismiss_migration_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/paypal-commerce/ajax-handlers.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rpsfw_ppcp_process_cart_payment`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax rpsfw_ppcp_ajax_process_cart_payment() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/paypal-commerce/ajax-handlers.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:rpsfw_ppcp_process_cart_subscription`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax rpsfw_ppcp_ajax_process_cart_subscription() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/paypal-commerce/class-paypal-commerce-subscriptions.php:100` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rpsfw_ppcp_create_subscription`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_create_subscription() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rpsfw-ppcp-create-subscription'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/stripe/class-gateway-stripe.php:123` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rpsfw_stripe_finalize_order`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_finalize_order() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rpsfw-stripe-finalize-order'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/stripe/class-stripe-subscriptions.php:103` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rpsfw_stripe_create_subscription`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_create_subscription() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['rpsfw-stripe-create-subscription'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/stripe/stripe-webhook-handler.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:rpsfw_stripe_webhook`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler rpsfw_stripe_webhook_handler() dispatches request data to a runtime-resolved callable/shortcode (effect is bounded by what else the site registers, not by this body) (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/paypal-commerce/ajax-handlers.php:516` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/paypal-commerce/ajax-handlers.php:534` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/paypal-commerce/ajax-handlers.php:578` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/paypal-commerce/ajax-handlers.php:591` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/paypal-commerce/ajax-handlers.php:646` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=paypal_commerce_order_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/stripe/class-stripe-api.php:1221` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/stripe/class-stripe-order-refund-panel.php:315` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=ch_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/stripe/class-stripe-order-refund-panel.php:330` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_rpsfw_stripe_charge_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/stripe/class-stripe-order-refund-panel.php:333` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_rpsfw_stripe_charge_currency, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/paypal-commerce/ajax-handlers.php:660` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler rpsfw_ppcp_ajax_process_cart_payment is [PUBLIC | HIGH] with guard=rpsfw-ppcp-create-order and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/paypal-commerce/ajax-handlers.php:959` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler rpsfw_ppcp_ajax_process_cart_subscription is [PUBLIC | HIGH] with guard=rpsfw-ppcp-create-subscription and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/paypal-commerce/class-paypal-commerce-subscriptions.php:267` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_create_subscription is [PUBLIC | HIGH] with guard=rpsfw-ppcp-create-subscription and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/stripe/class-gateway-stripe.php:859` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_finalize_order is [PUBLIC | HIGH] with guard=rpsfw-stripe-finalize-order and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/stripe/class-stripe-subscriptions.php:904` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_create_subscription is [PUBLIC | HIGH] with guard=rpsfw-stripe-create-subscription and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/stripe/class-stripe-subscriptions.php:2776` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_create_setup_intent is [PUBLIC | HIGH] with guard=rpsfw-stripe-create-setup-intent and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/paypal-commerce/class-paypal-commerce-webhooks.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/paypal-commerce/class-paypal-commerce-webhooks.php
+++ b/includes/paypal-commerce/class-paypal-commerce-webhooks.php
@@ -123 +123 @@
+        // FIX: use an allowlist; validate_file($raw_body) and restrict to a known base dir
         $raw_body = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/stripe/stripe-webhook-handler.php:21` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/stripe/stripe-webhook-handler.php
+++ b/includes/stripe/stripe-webhook-handler.php
@@ -21 +21 @@
+    // FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
     $payload = @file_get_contents( 'php://input' );
```

### ⚫ XSS — `includes/subscriptions/class-rpsfw-subscription-product.php:428` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/subscriptions/class-rpsfw-subscription-product.php
+++ b/includes/subscriptions/class-rpsfw-subscription-product.php
@@ -428 +428 @@
+			// FIX: esc_html( $loop )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="checkbox" class="checkbox rpsfw-variation-is-subscription" name="_rpsfw_is_subscription[<?php echo esc_attr( $loop ); ?>]" <?php checked( $is_subscription, 'yes' ); ?> />
```

---

```
======================================
Round Summary

Target:          restore-paypal-standard-for-woocommerce
Version:         4.0.0
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      25  FalsePositives(x-verified): 3
Root Cause:      WC_Gateway_PayPal_Commerce::log( 'Payment data: ' . print_r( $payment_data, true
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
