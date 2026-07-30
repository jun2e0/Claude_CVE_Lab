# Vulnerability Scan Report — `woocommerce-multilingual` v5.5.7

- Generated: 2026-07-30 05:23:15Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cea918c90dbdbbff6f765b1ccaaac6b03b4cb8852a9be763794b0a5578e1bee6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 2 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 8 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 8 |

> Knowledge base has 18 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 LFI — `classes/Rest/Generic.php:25` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/Rest/Generic.php
+++ b/classes/Rest/Generic.php
@@ -25 +25 @@
+		// FIX: use an allowlist; validate_file($lang) and restrict to a known base dir
 		if ( empty( $lang ) && ! empty( $include ) ) {
```

### 🟠 DESERIALIZE — `classes/order-property-filter/class-wcml-payment-method-filter.php:31` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/order-property-filter/class-wcml-payment-method-filter.php
+++ b/classes/order-property-filter/class-wcml-payment-method-filter.php
@@ -31 +31 @@
+				// FIX: json_decode($settings) OR unserialize($settings, ['allowed_classes' => false])
 				$settings = maybe_unserialize( get_option( 'woocommerce_' . $payment_gateway->id . '_settings' ) );
```

### 🟠 RCE — `classes/wcml-setup/class-wcml-setup.php:238` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/classes/wcml-setup/class-wcml-setup.php
+++ b/classes/wcml-setup/class-wcml-setup.php
@@ -238 +238 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $handler ) + allowlist
 					call_user_func( $handler, $_REQUEST );
```

### 🟠 DESERIALIZE — `compatibility/WcBookings/MulticurrencyHooks.php:492` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/compatibility/WcBookings/MulticurrencyHooks.php
+++ b/compatibility/WcBookings/MulticurrencyHooks.php
@@ -492 +492 @@
+// FIX: json_decode($fields) OR unserialize($fields, ['allowed_classes' => false])
 $fields = maybe_unserialize( get_post_meta( $original_id, '_wc_booking_pricing', true ) );
```

### 🟡 XSS — `compatibility/TheEventsCalendar/class-wcml-the-events-calendar.php:419` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/compatibility/TheEventsCalendar/class-wcml-the-events-calendar.php
+++ b/compatibility/TheEventsCalendar/class-wcml-the-events-calendar.php
@@ -419 +419 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo "<script type=\"text/javascript\">
```

### 🟡 XSS — `inc/class-wcml-terms.php:98` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-terms.php
+++ b/inc/class-wcml-terms.php
@@ -98 +98 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div class="updated"><p>' . $message . '</p></div>';
```

### 🟢 SQLI — `classes/Orders/Helper.php:37` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $orderId)]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/classes/Orders/Helper.php
+++ b/classes/Orders/Helper.php
@@ -37 +37 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $currency )   /* never interpolate raw */
 $currency = $wpdb->get_var(
```

### 🟢 DESERIALIZE — `compatibility/WcTabManager/class-wcml-tab-manager.php:132` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/compatibility/WcTabManager/class-wcml-tab-manager.php
+++ b/compatibility/WcTabManager/class-wcml-tab-manager.php
@@ -132 +132 @@
+// FIX: json_decode($orig_prod_tabs) OR unserialize($orig_prod_tabs, ['allowed_classes' => false])
 $orig_prod_tabs = maybe_unserialize( get_post_meta( $original_product_id, '_product_tabs', true ) );
```

### 🟢 RCE — `inc/class-wcml-orders.php:322` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $orderId)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-orders.php
+++ b/inc/class-wcml-orders.php
@@ -322 +322 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $getLanguage ) + allowlist
 return call_user_func_array( curryN( 1, $getLanguage ), func_get_args() );
```

### ⚪ LFI — `classes/PaymentGateways/Hooks.php:224` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/PaymentGateways/Hooks.php
+++ b/classes/PaymentGateways/Hooks.php
@@ -224 +224 @@
+				// FIX: use an allowlist; validate_file($gatewaySettings['mode']) and restrict to a known base dir
 				return $gatewaySettings['mode'] == 'include' && ! in_array( $customer_country, $gatewaySettings['countries'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `addons/wpml-dependencies/lib/classes/notices/DismissNotices.php:11` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpml_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax toggleDismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-wcml-languages-upgrader.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hide_wcml_translations_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax hide_wcml_translations_message() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-wcml-troubleshooting.php:34` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:trbl_sync_variations`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax trbl_sync_variations() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-wcml-troubleshooting.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:trbl_gallery_images`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax trbl_gallery_images() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-wcml-troubleshooting.php:36` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:trbl_sync_categories`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax trbl_sync_categories() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-wcml-upgrade.php:59` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcml_hide_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax hide_upgrade_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/class-wcml-url-translation.php:70` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcml_update_base_translation`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcml_update_base_translation() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/currencies/currency-switcher/class-wcml-currency-switcher-ajax.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wcml_currencies_switcher_save_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wcml_currencies_switcher_save_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `addons/wpml-dependencies/lib/classes/wpml-wp/class-wpml-wp-api.php:598` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/addons/wpml-dependencies/lib/classes/wpml-wp/class-wpml-wp-api.php
+++ b/addons/wpml-dependencies/lib/classes/wpml-wp/class-wpml-wp-api.php
@@ -598 +598 @@
+		// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 		$raw_post_data = @file_get_contents( 'php://input' );
```

### ⚫ XSS — `compatibility/WcBookings/MulticurrencyHooks.php:537` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/compatibility/WcBookings/MulticurrencyHooks.php
+++ b/compatibility/WcBookings/MulticurrencyHooks.php
@@ -537 +537 @@
+							// FIX: esc_html( $currency )   /* or esc_attr / wp_kses_post depending on context */
 							value="<?php echo esc_html( $currency ); ?>" <?php echo $current_booking_currency == $currency ? 'selected="selected"' : ''; ?>><?php echo esc_html( $wc_currencies[ $currency ] ); ?></option>
```

### ⚫ XSS — `inc/class-wcml-orders.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-orders.php
+++ b/inc/class-wcml-orders.php
@@ -195 +195 @@
+									// FIX: esc_html( $l['language_code'] )   /* or esc_attr / wp_kses_post depending on context */
 									value="<?php echo esc_attr( $l['language_code'] ); ?>" <?php echo $selected_lang == $l['language_code'] ? 'selected="selected"' : ''; ?>><?php echo esc_html( $l['translated_name'] ); ?></option>
```

### ⚫ SQLI — `inc/class-wcml-products.php:426` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-products.php
+++ b/inc/class-wcml-products.php
@@ -426 +426 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
 		$ids = $this->wpdb->get_col( $this->wpdb->prepare( "SELECT meta_id FROM {$this->wpdb->postmeta} WHERE post_id = %d AND meta_key = %s", $post_id, $meta_key ) );
```

### ⚫ SQLI — `inc/class-wcml-terms.php:225` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-terms.php
+++ b/inc/class-wcml-terms.php
@@ -225 +225 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $is_original )   /* never interpolate raw */
 		$is_original = $this->wpdb->get_var( $this->wpdb->prepare( "SELECT source_language_code IS NULL FROM {$this->wpdb->prefix}icl_translations WHERE element_id=%d AND element_type=%s", $tt_id, $taxonomy ) );
```

### ⚫ SQLI — `inc/class-wcml-terms.php:854` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-terms.php
+++ b/inc/class-wcml-terms.php
@@ -854 +854 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $translations )   /* never interpolate raw */
 		$translations = $this->wpdb->get_results( $this->wpdb->prepare( "SELECT t2.element_id, t2.source_language_code FROM {$this->wpdb->prefix}icl_translations AS t1 LEFT JOIN {$this->wpdb->prefix}icl_translations AS t2 ON t1.trid = t2.trid WHERE t1.element_id = %d AND t1.element_type = %s ", $t_id, 'tax_' . $taxonomy ) );
```

### ⚫ XSS — `inc/class-wcml-upgrade.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-wcml-upgrade.php
+++ b/inc/class-wcml-upgrade.php
@@ -92 +92 @@
+					// FIX: esc_html( $k )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="<?php echo esc_attr( $k ); ?>" class="updated">
```

### ⚫ SQLI — `inc/currencies/class-wcml-custom-prices.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/currencies/class-wcml-custom-prices.php
+++ b/inc/currencies/class-wcml-custom-prices.php
@@ -106 +106 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $variation_ids )   /* never interpolate raw */
 				$variation_ids = $this->wpdb->get_col( $this->wpdb->prepare( "SELECT ID FROM {$this->wpdb->posts} WHERE post_parent = %d", $product_id ) );
```

---

```
======================================
Round Summary

Target:          woocommerce-multilingual
Version:         5.5.7
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      18  FalsePositives(x-verified): 8
Root Cause:      if ( empty( $lang ) && ! empty( $include ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
