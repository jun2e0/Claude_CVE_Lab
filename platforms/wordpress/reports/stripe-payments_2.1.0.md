# Vulnerability Scan Report — `stripe-payments` v2.1.0

- Generated: 2026-07-29 01:59:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `65c735a29c893714f503565087a1cc4f7ac1ba38dfb5c0cf7b22c386332f0c0f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 9 |
| 🟣 authz_review | 9 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/class-asp-utils-misc.php:10` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/class-asp-utils-misc.php
+++ b/includes/class-asp-utils-misc.php
@@ -10 +10 @@
+			// FIX: use an allowlist; validate_file($pageURL) and restrict to a known base dir
 			$pageURL = str_replace( ':443', '', $pageURL ); //remove any port number from the URL value (some hosts include the port number with this).
```

### 🟢 XSS — `admin/includes/class-asp-admin-product-meta-boxes.php:140` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-asp-admin-product-meta-boxes.php
+++ b/admin/includes/class-asp-admin-product-meta-boxes.php
@@ -140 +140 @@
+// FIX: esc_html( $current_val )   /* or esc_attr / wp_kses_post depending on context */
 echo SwpmUtils::membership_level_dropdown( $current_val );
```

### 🟢 XSS — `admin/includes/class-asp-admin-product-meta-boxes.php:888` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-asp-admin-product-meta-boxes.php
+++ b/admin/includes/class-asp-admin-product-meta-boxes.php
@@ -888 +888 @@
+// FIX: esc_html( $current_no_popup_thumb )   /* or esc_attr / wp_kses_post depending on context */
 <label><input type="checkbox" name="asp_product_no_popup_thumbnail" value="1" <?php echo ( $current_no_popup_thumb === '1' ) ? ' checked' : ''; ?> /> <?php _e( "Don't use product thumbnail in Stripe pop-up", 'stripe-payments' ); ?></label>
```

### 🟢 XSS — `admin/includes/class-asp-admin-product-meta-boxes.php:930` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-asp-admin-product-meta-boxes.php
+++ b/admin/includes/class-asp-admin-product-meta-boxes.php
@@ -930 +930 @@
+// FIX: esc_html( $collect_billing_addr )   /* or esc_attr / wp_kses_post depending on context */
 <label><input type="checkbox" name="asp_product_collect_billing_addr" value="1" <?php echo ( $collect_billing_addr === '1' ) ? ' checked' : ''; ?>><?php echo __( 'Collect Address on Checkout', 'stripe-payments' ); ?> </label>
```

### 🟢 XSS — `admin/includes/class-asp-admin-product-meta-boxes.php:935` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-asp-admin-product-meta-boxes.php
+++ b/admin/includes/class-asp-admin-product-meta-boxes.php
@@ -935 +935 @@
+// FIX: esc_html( $collect_shipping_addr )   /* or esc_attr / wp_kses_post depending on context */
 echo ( $collect_shipping_addr === '1' || $collect_shipping_addr === '' ) ? ' checked' : '';
```

### 🟢 XSS — `admin/includes/class-asp-admin-product-meta-boxes.php:942` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-asp-admin-product-meta-boxes.php
+++ b/admin/includes/class-asp-admin-product-meta-boxes.php
@@ -942 +942 @@
+// FIX: esc_html( $collect_shipping_addr )   /* or esc_attr / wp_kses_post depending on context */
 echo ( $collect_shipping_addr === '0' ) ? ' checked' : '';
```

### 🟢 XSS — `admin/includes/class-asp-admin-product-meta-boxes.php:953` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-asp-admin-product-meta-boxes.php
+++ b/admin/includes/class-asp-admin-product-meta-boxes.php
@@ -953 +953 @@
+// FIX: esc_html( $current_val )   /* or esc_attr / wp_kses_post depending on context */
 <input type="text" name="asp_product_thankyou_page" style="width: 100%;" value="<?php echo ! empty( $current_val ) ? $current_val : ''; ?>">
```

### 🟢 XSS — `admin/includes/class-asp-admin-product-meta-boxes.php:979` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-asp-admin-product-meta-boxes.php
+++ b/admin/includes/class-asp-admin-product-meta-boxes.php
@@ -979 +979 @@
+// FIX: esc_html( $button_only )   /* or esc_attr / wp_kses_post depending on context */
 <label><input type="checkbox" name="asp_product_button_only" value="1" <?php echo ( $button_only == 1 ) ? ' checked' : ''; ?>> <?php _e( 'Show Button Only', 'stripe-payments' ); ?></label>
```

### 🟢 XSS — `admin/includes/class-asp-admin-product-meta-boxes.php:1011` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-asp-admin-product-meta-boxes.php
+++ b/admin/includes/class-asp-admin-product-meta-boxes.php
@@ -1011 +1011 @@
+// FIX: esc_html( $current_val )   /* or esc_attr / wp_kses_post depending on context */
 <label><input type="radio" name="asp_product_custom_field" value="2" <?php echo ( $current_val === '2' || $current_val === '' ) ? ' checked' : ''; ?>><?php echo __( 'Use Global Setting', 'stripe-payments' ); ?> </label>
```

### 🟢 XSS — `admin/includes/class-asp-admin-product-meta-boxes.php:1022` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/includes/class-asp-admin-product-meta-boxes.php
+++ b/admin/includes/class-asp-admin-product-meta-boxes.php
@@ -1022 +1022 @@
+// FIX: esc_html( $current_val )   /* or esc_attr / wp_kses_post depending on context */
 <label><input type="radio" name="asp_product_coupons_setting" value="2" <?php echo ( $current_val === '2' || $current_val === '' ) ? ' checked' : ''; ?>><?php echo __( 'Use Global Setting', 'stripe-payments' ); ?> </label>
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-coupons.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:asp_check_coupon`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler frontend_check_coupon() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-order.php:80` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:asp_order_capture_confirm`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax order_capture_confirm() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/includes/class-order.php:81` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:asp_order_capture_cancel`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax order_capture_cancel() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-asp-pp-ajax.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:asp_pp_create_pi`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_create_pi() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['asp_pp_ajax_create_pi_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-asp-pp-ajax.php:29` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:asp_pp_confirm_pi`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_confirm_pi() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['asp_pp_ajax_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-asp-pp-ajax.php:38` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:asp_pp_payment_error`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'asp_pp_payment_error' -> pp_payment_error() (handler unresolved; review authorization)

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-asp-pp-ajax.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:asp_pp_check_coupon`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler handle_check_coupon() reads/renders post content or meta (via a helper it calls) with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-asp-pp-ajax.php:25` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:asp_pp_create_pi`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handle_create_pi() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-asp-process-ipn-ng.php:31` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:asp_next_action_results`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_next_action_results() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['asp_payment_form_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          stripe-payments
Version:         2.1.0
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      19  FalsePositives(x-verified): 0
Root Cause:      $pageURL = str_replace( ':443', '', $pageURL ); //remove any port number from th
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
