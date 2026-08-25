# Vulnerability Scan Report — `autoship-cloud` v2.16.1

- Generated: 2026-08-25 01:30:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `70d5f1610f1a7c061827440a146de7bbe3fdf3d82a9e7b4c6c1a712fa6477358`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🔶 axis_review | 4 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 4 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 RCE — `app/Domain/PaymentIntegrations/PayPalPaymentIntegration.php:189` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `assert`  |  **Severity hint:** critical  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-rce-exec`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches assert with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches assert

**Suggested fix (diff):**

```diff
--- a/app/Domain/PaymentIntegrations/PayPalPaymentIntegration.php
+++ b/app/Domain/PaymentIntegrations/PayPalPaymentIntegration.php
@@ -189 +189 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $payment_source ) + allowlist
 assert( $payment_source instanceof \WooCommerce\PayPalCommerce\ApiClient\Entity\PaymentSource );
```

### 🟠 XSS — `app/Modules/WholesalePricing/Services/WholesaleAdminHandler.php:163` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/app/Modules/WholesalePricing/Services/WholesaleAdminHandler.php
+++ b/app/Modules/WholesalePricing/Services/WholesaleAdminHandler.php
@@ -163 +163 @@
+// FIX: esc_html( $contents )   /* or esc_attr / wp_kses_post depending on context */
 echo $contents; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟠 OPEN_REDIRECT — `src/scheduled-orders.php:3572` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/src/scheduled-orders.php
+++ b/src/scheduled-orders.php
@@ -3572 +3572 @@
+	// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 	wp_redirect( $url ); // phpcs:ignore WordPress.Security.SafeRedirect.wp_redirect_wp_redirect
```

### 🟠 XSS — `src/wholesale-pricing.php:1857` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/wholesale-pricing.php
+++ b/src/wholesale-pricing.php
@@ -1857 +1857 @@
+// FIX: esc_html( $contents )   /* or esc_attr / wp_kses_post depending on context */
 echo $contents; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 OPTIONS_WRITE — `app/Core/Implementations/WordPressSettings.php:42` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Core/Implementations/WordPressSettings.php
+++ b/app/Core/Implementations/WordPressSettings.php
@@ -42 +42 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return \update_option( $name, $value );
```

### 🟢 SSRF — `app/Services/Nextime/Implementations/WordPressNextimeHttpClient.php:74` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/Services/Nextime/Implementations/WordPressNextimeHttpClient.php
+++ b/app/Services/Nextime/Implementations/WordPressNextimeHttpClient.php
@@ -74 +74 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $endpoint, $args );
```

### 🟢 SSRF — `app/Services/QPilot/QPilotHttpClient.php:167` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $endpoint)]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/app/Services/QPilot/QPilotHttpClient.php
+++ b/app/Services/QPilot/QPilotHttpClient.php
@@ -167 +167 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $url, $args );
```

### 🟢 OPTIONS_WRITE — `app/Services/QuickLinks/AuditLog/Implementations/WordPressAuditFunctions.php:56` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Services/QuickLinks/AuditLog/Implementations/WordPressAuditFunctions.php
+++ b/app/Services/QuickLinks/AuditLog/Implementations/WordPressAuditFunctions.php
@@ -56 +56 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( $option, $value );
```

### 🟢 OPTIONS_WRITE — `app/Services/QuickLinks/Confirmation/Implementations/WordPressConfirmationFunctions.php:56` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/Services/QuickLinks/Confirmation/Implementations/WordPressConfirmationFunctions.php
+++ b/app/Services/QuickLinks/Confirmation/Implementations/WordPressConfirmationFunctions.php
@@ -56 +56 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( $option, $value );
```

### 🟢 OPTIONS_WRITE — `src/admin.php:2201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/admin.php
+++ b/src/admin.php
@@ -2201 +2201 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'autoship_token_auth', $token_response->access_token );
```

### 🟢 RCE — `src/cart.php:345` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $cart_item_data/$product_id/$quantity/$schedule_data/$variation_id)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/src/cart.php
+++ b/src/cart.php
@@ -345 +345 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $schedule_values ) + allowlist
 extract( $schedule_values ); // phpcs:ignore WordPress.PHP.DontExtract.extract_extract
```

### 🟢 RCE — `src/cart.php:416` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $cart_item_data)]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/src/cart.php
+++ b/src/cart.php
@@ -416 +416 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $schedule_values ) + allowlist
 extract( $schedule_values ); // phpcs:ignore WordPress.PHP.DontExtract.extract_extract
```

### 🔵 HEADER_INJECTION — `app/Modules/WholesalePricing/Services/WholesaleAdminHandler.php:156` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Modules/WholesalePricing/Services/WholesaleAdminHandler.php
+++ b/app/Modules/WholesalePricing/Services/WholesaleAdminHandler.php
@@ -156 +156 @@
+		// FIX: strip CR/LF and sanitize before header( $file )
 		header( 'Content-Disposition: attachment;filename="' . $file . '"' );
```

### 🔵 LFI — `app/Modules/WholesalePricing/Services/WholesaleAdminHandler.php:162` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/app/Modules/WholesalePricing/Services/WholesaleAdminHandler.php
+++ b/app/Modules/WholesalePricing/Services/WholesaleAdminHandler.php
@@ -162 +162 @@
+		// FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
 		$contents = file_get_contents( $path . $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🔵 HEADER_INJECTION — `src/wholesale-pricing.php:1850` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/wholesale-pricing.php
+++ b/src/wholesale-pricing.php
@@ -1850 +1850 @@
+		// FIX: strip CR/LF and sanitize before header( $file )
 		header( 'Content-Disposition: attachment;filename="' . $file . '"' );
```

### 🔵 LFI — `src/wholesale-pricing.php:1856` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/wholesale-pricing.php
+++ b/src/wholesale-pricing.php
@@ -1856 +1856 @@
+		// FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
 		$contents = file_get_contents( $path . $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### ⚪ RCE — `src/cart.php:482` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/cart.php
+++ b/src/cart.php
@@ -482 +482 @@
+	// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $schedule_data ) + allowlist
 	extract( $schedule_data ); // phpcs:ignore WordPress.PHP.DontExtract.extract_extract
```

### ⚪ RCE — `src/cart.php:526` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/cart.php
+++ b/src/cart.php
@@ -526 +526 @@
+	// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $schedule_data ) + allowlist
 	extract( $schedule_data ); // phpcs:ignore WordPress.PHP.DontExtract.extract_extract
```

### ⚪ XSS — `src/scheduled-orders.php:7378` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/scheduled-orders.php
+++ b/src/scheduled-orders.php
@@ -7378 +7378 @@
+	// FIX: esc_html( $s )   /* or esc_attr / wp_kses_post depending on context */
 	echo apply_filters( 'autoship_scheduled_order_payment_form_add_method_link', sprintf( '<div class="add-payment-method-link"><a href="%1$s">%2$s</a></div>', $url, __( 'Add New Payment Method', 'autoship' ) ), $autoship_order, $customer_id, $autoship_customer_id ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚪ LFI — `src/wholesale-pricing.php:1473` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/wholesale-pricing.php
+++ b/src/wholesale-pricing.php
@@ -1473 +1473 @@
+			// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 			$file = fopen( $path . $filename, 'a+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
```

### ⚪ OPTIONS_WRITE — `src/wholesale-pricing.php:1534` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/wholesale-pricing.php
+++ b/src/wholesale-pricing.php
@@ -1534 +1534 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		return update_option( '__autoship_bulk_scheduled_orders_wholesale_price_file', $file );
```

### ⚪ XSS — `templates/admin/reports.php:46` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin/reports.php
+++ b/templates/admin/reports.php
@@ -46 +46 @@
+			// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo admin_url( 'admin.php?page=reports&tab='. $tab ); ?>" class="nav-tab <?php echo $values['link_class']; ?> <?php echo $active_tab == $tab ? 'nav-tab-active' : ''; ?>"><?php echo $values['label']; // phpcs:ignore ?></a>
```

### ⚪ XSS — `templates/admin/reports.php:50` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/templates/admin/reports.php
+++ b/templates/admin/reports.php
@@ -50 +50 @@
+		// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="<?php echo $tab; ?>" style="display:<?php echo $active_tab == $tab ? 'block' : 'none'; //phpcs:ignore ?>;">
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/ajax.php:110` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:autoship_get_scheduled_orders_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax autoship_ajax_get_scheduled_orders_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/api.php:198` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:autoship_get_scheduled_orders_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax autoship_ajax_get_scheduled_orders_settings() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin/reports.php:46` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `templates/admin/reports.php:50` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `app/Modules/Snooze/Controllers/SnoozeAjaxController.php:91` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler snooze_order is [PUBLIC | HIGH] with guard=autoship-snooze-nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `app/Modules/Snooze/Controllers/SnoozeAjaxController.php:212` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler cancel_snooze is [PUBLIC | HIGH] with guard=autoship-snooze-nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/scheduled-orders.php:7440` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/scheduled-orders.php
+++ b/src/scheduled-orders.php
@@ -7440 +7440 @@
+					// FIX: esc_html( $skin['action_btn'] )   /* or esc_attr / wp_kses_post depending on context */
 					class="<?php echo esc_attr( $skin['action_btn'] ); ?> <?php echo sanitize_html_class( strtolower( $key ) ); ?>"
```

### ⚫ XSS — `src/scheduled-orders.php:7441` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/scheduled-orders.php
+++ b/src/scheduled-orders.php
@@ -7441 +7441 @@
+					// FIX: esc_html( $autoship_order['id'] )   /* or esc_attr / wp_kses_post depending on context */
 					data-autoship-order="<?php echo esc_attr( $autoship_order['id'] ); ?>" data-autoship-action="<?php echo esc_attr( $key ); ?>"
```

### ⚫ XSS — `templates/admin/settings.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/settings.php
+++ b/templates/admin/settings.php
@@ -86 +86 @@
+			// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( admin_url( 'admin.php?page=autoship&tab=' . $item ) ); ?>" class="nav-tab <?php echo esc_attr( $values['link_class'] ); ?> <?php echo $active_tab === $item ? 'nav-tab-active' : ''; ?>"><?php echo wp_kses_post( $values['label'] ); ?></a>
```

### ⚫ XSS — `templates/admin/settings.php:104` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/settings.php
+++ b/templates/admin/settings.php
@@ -104 +104 @@
+			// FIX: esc_html( $item )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="<?php echo esc_attr( $item ); ?>" style="display:<?php echo esc_attr( $active_tab === $item ? 'block' : 'none' ); ?>;">
```

---

```
======================================
Round Summary

Target:          autoship-cloud
Version:         2.16.1
Finding:         rce via assert
Status:          likely_true_positive
Candidates:      29  FalsePositives(x-verified): 4
Root Cause:      assert( $payment_source instanceof \WooCommerce\PayPalCommerce\ApiClient\Entity\
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
