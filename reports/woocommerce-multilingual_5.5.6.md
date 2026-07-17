# Vulnerability Scan Report — `woocommerce-multilingual` v5.5.6

- Generated: 2026-07-17 08:53:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `fcd613035736fb7ab0fb764e08bff025e5e98dd538e227b92fdd73cf1b809a5e`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 3 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 7 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `classes/order-property-filter/class-wcml-payment-method-filter.php:33` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Both independent engines agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/classes/order-property-filter/class-wcml-payment-method-filter.php
+++ b/classes/order-property-filter/class-wcml-payment-method-filter.php
@@ -33 +33 @@
+				// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 				$settings = maybe_unserialize( get_option( 'woocommerce_' . $payment_gateway->id . '_settings' ) );
```

### 🟡 XSS — `compatibility/TheEventsCalendar/class-wcml-the-events-calendar.php:438` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/compatibility/TheEventsCalendar/class-wcml-the-events-calendar.php
+++ b/compatibility/TheEventsCalendar/class-wcml-the-events-calendar.php
@@ -438 +438 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo "<script type=\"text/javascript\">
```

### 🟡 DESERIALIZE — `compatibility/WcBookings/MulticurrencyHooks.php:643` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/compatibility/WcBookings/MulticurrencyHooks.php
+++ b/compatibility/WcBookings/MulticurrencyHooks.php
@@ -643 +643 @@
+// FIX: json_decode($fields) OR unserialize($fields, ['allowed_classes' => false])
 $fields = maybe_unserialize( get_post_meta( $original_id, '_wc_booking_pricing', true ) );
```

### 🟡 XSS — `inc/class-wcml-terms.php:109` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-terms.php
+++ b/inc/class-wcml-terms.php
@@ -109 +109 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="updated"><p>' . $message . '</p></div>';
```

### ⚪ LFI — `addons/wpml-dependencies/lib/classes/wpml-wp/class-wpml-wp-api.php:1109` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/addons/wpml-dependencies/lib/classes/wpml-wp/class-wpml-wp-api.php
+++ b/addons/wpml-dependencies/lib/classes/wpml-wp/class-wpml-wp-api.php
@@ -1109 +1109 @@
+		// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 		$raw_post_data = @file_get_contents( 'php://input' );
```

### ⚪ LFI — `classes/PaymentGateways/Hooks.php:254` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/PaymentGateways/Hooks.php
+++ b/classes/PaymentGateways/Hooks.php
@@ -254 +254 @@
+				// FIX: use an allowlist; validate_file($gatewaySettings['mode']) and restrict to a known base dir
 				return $gatewaySettings['mode'] == 'include' && ! in_array( $customer_country, $gatewaySettings['countries'] );
```

### ⚪ LFI — `classes/Rest/Generic.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/Rest/Generic.php
+++ b/classes/Rest/Generic.php
@@ -31 +31 @@
+		// FIX: use an allowlist; validate_file($lang) and restrict to a known base dir
 		if ( empty( $lang ) && ! empty( $include ) ) {
```

### ⚪ RCE — `classes/wcml-setup/class-wcml-setup.php:281` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/wcml-setup/class-wcml-setup.php
+++ b/classes/wcml-setup/class-wcml-setup.php
@@ -281 +281 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $handler ) + allowlist
 					call_user_func( $handler, $_REQUEST );
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-wcml-troubleshooting.php:41` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:trbl_sync_variations`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax trbl_sync_variations() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-wcml-upgrade.php:60` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcml_hide_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hide_upgrade_notice() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/wpml-dependencies/lib/classes/notices/DismissNotices.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpml_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax toggleDismiss() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `compatibility/WcBookings/MulticurrencyHooks.php:694` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/compatibility/WcBookings/MulticurrencyHooks.php
+++ b/compatibility/WcBookings/MulticurrencyHooks.php
@@ -694 +694 @@
+							// FIX: esc_html( $currency )   /* or esc_attr / wp_kses_post depending on context */
 							value="<?php echo esc_html( $currency ); ?>" <?php echo $current_booking_currency == $currency ? 'selected="selected"' : ''; ?>><?php echo esc_html( $wc_currencies[ $currency ] ); ?></option>
```

### ⚫ XSS — `inc/class-wcml-orders.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-orders.php
+++ b/inc/class-wcml-orders.php
@@ -229 +229 @@
+									// FIX: esc_html( $l['language_code'] )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr( $l['language_code'] ); ?>" <?php echo $selected_lang == $l['language_code'] ? 'selected="selected"' : ''; ?>><?php echo esc_html( $l['translated_name'] ); ?></option>
```

### ⚫ SQLI — `inc/class-wcml-products.php:525` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-products.php
+++ b/inc/class-wcml-products.php
@@ -525 +525 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
 		$ids = $this->wpdb->get_col( $this->wpdb->prepare( "SELECT meta_id FROM {$this->wpdb->postmeta} WHERE post_id = %d AND meta_key = %s", $post_id, $meta_key ) );
```

### ⚫ SQLI — `inc/class-wcml-terms.php:244` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-terms.php
+++ b/inc/class-wcml-terms.php
@@ -244 +244 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $is_original )   /* never interpolate raw */
 		$is_original = $this->wpdb->get_var( $this->wpdb->prepare( "SELECT source_language_code IS NULL FROM {$this->wpdb->prefix}icl_translations WHERE element_id=%d AND element_type=%s", $tt_id, $taxonomy ) );
```

### ⚫ SQLI — `inc/class-wcml-terms.php:916` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-terms.php
+++ b/inc/class-wcml-terms.php
@@ -916 +916 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $translations )   /* never interpolate raw */
 		$translations = $this->wpdb->get_results( $this->wpdb->prepare( "SELECT t2.element_id, t2.source_language_code FROM {$this->wpdb->prefix}icl_translations AS t1 LEFT JOIN {$this->wpdb->prefix}icl_translations AS t2 ON t1.trid = t2.trid WHERE t1.element_id = %d AND t1.element_type = %s ", $t_id, 'tax_' . $taxonomy ) );
```

### ⚫ XSS — `inc/class-wcml-upgrade.php:94` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-upgrade.php
+++ b/inc/class-wcml-upgrade.php
@@ -94 +94 @@
+					// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="<?php echo esc_attr( $k ); ?>" class="updated">
```

### ⚫ SQLI — `inc/currencies/class-wcml-custom-prices.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/currencies/class-wcml-custom-prices.php
+++ b/inc/currencies/class-wcml-custom-prices.php
@@ -117 +117 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $variation_ids )   /* never interpolate raw */
 				$variation_ids = $this->wpdb->get_col( $this->wpdb->prepare( "SELECT ID FROM {$this->wpdb->posts} WHERE post_parent = %d", $product_id ) );
```

---

```
======================================
Round Summary

Target:          woocommerce-multilingual
Version:         5.5.6
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 7
Root Cause:      $settings = maybe_unserialize( get_option( 'woocommerce_' . $payment_gateway->id
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
