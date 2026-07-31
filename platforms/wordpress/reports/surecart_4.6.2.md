# Vulnerability Scan Report — `surecart` v4.6.2

- Generated: 2026-07-31 04:03:50Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `764635801b968c212c217e674194b5dd9ca773962d4c41661830b9a442667532`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 8 |
| ⚫ likely_false_positive | 44 |

> Knowledge base has 44 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `app/src/Controllers/Rest/SettingsController.php:61` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Rest/SettingsController.php
+++ b/app/src/Controllers/Rest/SettingsController.php
@@ -61 +61 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'sc_uninstall', $request->get_param( 'uninstall' ) );
```

### 🟠 OPTIONS_WRITE — `app/src/Controllers/Rest/SettingsController.php:66` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Rest/SettingsController.php
+++ b/app/src/Controllers/Rest/SettingsController.php
@@ -66 +66 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'sc_stripe_payment_element', $request->get_param( 'stripe_payment_element' ) === false ? 0 : 1 );
```

### 🟠 OPTIONS_WRITE — `app/src/Controllers/Rest/SettingsController.php:71` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Rest/SettingsController.php
+++ b/app/src/Controllers/Rest/SettingsController.php
@@ -71 +71 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'surecart_use_esm_loader', $request->get_param( 'use_esm_loader' ) );
```

### 🟠 OPTIONS_WRITE — `app/src/Controllers/Rest/SettingsController.php:76` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Rest/SettingsController.php
+++ b/app/src/Controllers/Rest/SettingsController.php
@@ -76 +76 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'sc_slide_out_cart_disabled', (bool) $request->get_param( 'slide_out_cart_disabled' ) );
```

### 🟠 OPTIONS_WRITE — `app/src/Controllers/Rest/SettingsController.php:80` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Rest/SettingsController.php
+++ b/app/src/Controllers/Rest/SettingsController.php
@@ -80 +80 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'surecart_auto_sync_user_to_customer', (bool) $request->get_param( 'auto_sync_user_to_customer' ) );
```

### 🟠 OPTIONS_WRITE — `app/src/Controllers/Rest/SettingsController.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Rest/SettingsController.php
+++ b/app/src/Controllers/Rest/SettingsController.php
@@ -84 +84 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'surecart_checkout_show_login_prompt', (bool) $request->get_param( 'checkout_show_login_prompt' ) );
```

### 🟠 OPTIONS_WRITE — `app/src/Controllers/Rest/SettingsController.php:89` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Rest/SettingsController.php
+++ b/app/src/Controllers/Rest/SettingsController.php
@@ -89 +89 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'surecart_load_block_assets_on_demand', $request->get_param( 'load_block_assets_on_demand' ) );
```

### 🟠 OPTIONS_WRITE — `app/src/Controllers/Rest/SettingsController.php:94` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Rest/SettingsController.php
+++ b/app/src/Controllers/Rest/SettingsController.php
@@ -94 +94 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'surecart_order_bump_design', (bool) $request->get_param( 'modern_order_bump' ) ? 'modern' : 'classic' );
```

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `app/src/Controllers/Rest/IncomingWebhooksController.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Rest/IncomingWebhooksController.php
+++ b/app/src/Controllers/Rest/IncomingWebhooksController.php
@@ -87 +87 @@
+		// FIX: strip CR/LF and sanitize before header( $response )
 		$response->header( 'X-WP-TotalPages', (int) ceil( $total / (int) $per_page ) );
```

### ⚫ HEADER_INJECTION — `app/src/Controllers/Rest/IntegrationsController.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Rest/IntegrationsController.php
+++ b/app/src/Controllers/Rest/IntegrationsController.php
@@ -69 +69 @@
+		// FIX: strip CR/LF and sanitize before header( $response )
 		$response->header( 'X-WP-TotalPages', (int) ceil( $total / (int) $per_page ) );
```

### ⚫ LFI — `app/src/Middleware/WebhooksMiddleware.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/src/Middleware/WebhooksMiddleware.php
+++ b/app/src/Middleware/WebhooksMiddleware.php
@@ -82 +82 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		return file_get_contents( 'php://input' );
```

### ⚫ HEADER_INJECTION — `app/helpers/cookie-helpers.php:65` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/app/helpers/cookie-helpers.php
+++ b/app/helpers/cookie-helpers.php
@@ -65 +65 @@
+// FIX: strip CR/LF and sanitize before header( $name )
 setcookie( $name, $value, $options );
```

### ⚫ XSS — `app/src/Controllers/Admin/AffiliationClicks/AffiliationClicksListTable.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/AffiliationClicks/AffiliationClicksListTable.php
+++ b/app/src/Controllers/Admin/AffiliationClicks/AffiliationClicksListTable.php
@@ -240 +240 @@
+			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="status" value="<?php echo esc_attr( $_GET['status'] ); ?>" />
```

### ⚫ XSS — `app/src/Controllers/Admin/AffiliationPayouts/AffiliationPayoutsListTable.php:286` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/AffiliationPayouts/AffiliationPayoutsListTable.php
+++ b/app/src/Controllers/Admin/AffiliationPayouts/AffiliationPayoutsListTable.php
@@ -286 +286 @@
+			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="status" value="<?php echo esc_attr( $_GET['status'] ); ?>" />
```

### ⚫ XSS — `app/src/Controllers/Admin/AffiliationReferrals/AffiliationReferralsListTable.php:363` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/AffiliationReferrals/AffiliationReferralsListTable.php
+++ b/app/src/Controllers/Admin/AffiliationReferrals/AffiliationReferralsListTable.php
@@ -363 +363 @@
+			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="status" value="<?php echo esc_attr( $_GET['status'] ); ?>" />
```

### ⚫ XSS — `app/src/Controllers/Admin/AffiliationRequests/AffiliationRequestsListTable.php:196` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/AffiliationRequests/AffiliationRequestsListTable.php
+++ b/app/src/Controllers/Admin/AffiliationRequests/AffiliationRequestsListTable.php
@@ -196 +196 @@
+			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="status" value="<?php echo esc_attr( $_GET['status'] ); ?>" />
```

### ⚫ XSS — `app/src/Controllers/Admin/Affiliations/AffiliationsListTable.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Affiliations/AffiliationsListTable.php
+++ b/app/src/Controllers/Admin/Affiliations/AffiliationsListTable.php
@@ -268 +268 @@
+			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="status" value="<?php echo esc_attr( $_GET['status'] ); ?>" />
```

### ⚫ XSS — `app/src/Controllers/Admin/Invoices/InvoicesListTable.php:296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Invoices/InvoicesListTable.php
+++ b/app/src/Controllers/Admin/Invoices/InvoicesListTable.php
@@ -296 +296 @@
+			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="status" value="<?php echo esc_attr( $_GET['status'] ); ?>" />
```

### ⚫ XSS — `app/src/Controllers/Admin/Invoices/InvoicesListTable.php:300` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Invoices/InvoicesListTable.php
+++ b/app/src/Controllers/Admin/Invoices/InvoicesListTable.php
@@ -300 +300 @@
+			// FIX: esc_html( $_GET['live_mode'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="live_mode" value="<?php echo esc_attr( $_GET['live_mode'] ); ?>" />
```

### ⚫ XSS — `app/src/Controllers/Admin/Orders/OrdersListTable.php:378` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Orders/OrdersListTable.php
+++ b/app/src/Controllers/Admin/Orders/OrdersListTable.php
@@ -378 +378 @@
+			// FIX: esc_html( $displayed_order_fulfillment )   /* or esc_attr / wp_kses_post depending on context */
 			<option<?php selected( $displayed_order_fulfillment, 'unfulfilled' ); ?> value="unfulfilled"><?php echo esc_html_e( 'Unfulfilled', 'surecart' ); ?></option>
```

### ⚫ XSS — `app/src/Controllers/Admin/Orders/OrdersListTable.php:379` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Orders/OrdersListTable.php
+++ b/app/src/Controllers/Admin/Orders/OrdersListTable.php
@@ -379 +379 @@
+			// FIX: esc_html( $displayed_order_fulfillment )   /* or esc_attr / wp_kses_post depending on context */
 			<option<?php selected( $displayed_order_fulfillment, 'fulfilled' ); ?> value="fulfilled"><?php echo esc_html_e( 'Fulfilled', 'surecart' ); ?></option>
```

### ⚫ XSS — `app/src/Controllers/Admin/Orders/OrdersListTable.php:380` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Orders/OrdersListTable.php
+++ b/app/src/Controllers/Admin/Orders/OrdersListTable.php
@@ -380 +380 @@
+			// FIX: esc_html( $displayed_order_fulfillment )   /* or esc_attr / wp_kses_post depending on context */
 			<option<?php selected( $displayed_order_fulfillment, '"partially_fulfilled' ); ?> value="fulfilled"><?php echo esc_html_e( 'Partially Fulfilled', 'surecart' ); ?></option>
```

### ⚫ XSS — `app/src/Controllers/Admin/Orders/OrdersListTable.php:414` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Orders/OrdersListTable.php
+++ b/app/src/Controllers/Admin/Orders/OrdersListTable.php
@@ -414 +414 @@
+			// FIX: esc_html( $displayed_order_shipment )   /* or esc_attr / wp_kses_post depending on context */
 			<option<?php selected( $displayed_order_shipment, 'unshipped' ); ?> value="unshipped"><?php echo esc_html_e( 'Not Shipped', 'surecart' ); ?></option>
```

### ⚫ XSS — `app/src/Controllers/Admin/Orders/OrdersListTable.php:415` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Orders/OrdersListTable.php
+++ b/app/src/Controllers/Admin/Orders/OrdersListTable.php
@@ -415 +415 @@
+			// FIX: esc_html( $displayed_order_shipment )   /* or esc_attr / wp_kses_post depending on context */
 			<option<?php selected( $displayed_order_shipment, 'shipped' ); ?> value="shipped"><?php echo esc_html_e( 'Shipped', 'surecart' ); ?></option>
```

### ⚫ XSS — `app/src/Controllers/Admin/Orders/OrdersListTable.php:416` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Orders/OrdersListTable.php
+++ b/app/src/Controllers/Admin/Orders/OrdersListTable.php
@@ -416 +416 @@
+			// FIX: esc_html( $displayed_order_shipment )   /* or esc_attr / wp_kses_post depending on context */
 			<option<?php selected( $displayed_order_shipment, 'partially_shipped' ); ?> value="partially_shipped"><?php echo esc_html_e( 'Partially Shipped', 'surecart' ); ?></option>
```

### ⚫ XSS — `app/src/Controllers/Admin/Orders/OrdersListTable.php:417` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Orders/OrdersListTable.php
+++ b/app/src/Controllers/Admin/Orders/OrdersListTable.php
@@ -417 +417 @@
+			// FIX: esc_html( $displayed_order_shipment )   /* or esc_attr / wp_kses_post depending on context */
 			<option<?php selected( $displayed_order_shipment, 'delivered' ); ?> value="delivered"><?php echo esc_html_e( 'Delivered', 'surecart' ); ?></option>
```

### ⚫ XSS — `app/src/Controllers/Admin/Orders/OrdersListTable.php:432` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Orders/OrdersListTable.php
+++ b/app/src/Controllers/Admin/Orders/OrdersListTable.php
@@ -432 +432 @@
+			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="status" value="<?php echo esc_attr( $_GET['status'] ); ?>" />
```

### ⚫ XSS — `app/src/Controllers/Admin/Products/ProductsListTable.php:726` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Products/ProductsListTable.php
+++ b/app/src/Controllers/Admin/Products/ProductsListTable.php
@@ -726 +726 @@
+			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="status" value="<?php echo esc_attr( $_GET['status'] ); ?>" />
```

### ⚫ XSS — `app/src/Controllers/Admin/Tables/ListTable.php:268` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Tables/ListTable.php
+++ b/app/src/Controllers/Admin/Tables/ListTable.php
@@ -268 +268 @@
+				// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="page" value="<?php echo esc_attr( $_GET['page'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `app/src/Controllers/Admin/Tables/ListTable.php:271` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Tables/ListTable.php
+++ b/app/src/Controllers/Admin/Tables/ListTable.php
@@ -271 +271 @@
+				// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="status" value="<?php echo esc_attr( $_GET['status'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `app/src/Controllers/Admin/Tables/ListTable.php:274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/src/Controllers/Admin/Tables/ListTable.php
+++ b/app/src/Controllers/Admin/Tables/ListTable.php
@@ -274 +274 @@
+				// FIX: esc_html( $_GET['live_mode'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="live_mode" value="<?php echo esc_attr( $_GET['live_mode'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Blocks/Dashboard/DashboardPage/Block.php:99` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Blocks/Dashboard/DashboardPage/Block.php
+++ b/packages/blocks/Blocks/Dashboard/DashboardPage/Block.php
@@ -99 +99 @@
+		// FIX: esc_html( $back )   /* or esc_attr / wp_kses_post depending on context */
 		<sc-password-nag success-url="<?php echo esc_url( $back ); ?>"></sc-password-nag>
```

### ⚫ XSS — `packages/blocks/Controllers/ChargeController.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/ChargeController.php
+++ b/packages/blocks/Controllers/ChargeController.php
@@ -18 +18 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/CustomerController.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/CustomerController.php
+++ b/packages/blocks/Controllers/CustomerController.php
@@ -50 +50 @@
+				// FIX: esc_html( $back )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( $back ); ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/CustomerController.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/CustomerController.php
+++ b/packages/blocks/Controllers/CustomerController.php
@@ -88 +88 @@
+				// FIX: esc_html( $back )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( $back ); ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/DownloadController.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/DownloadController.php
+++ b/packages/blocks/Controllers/DownloadController.php
@@ -58 +58 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/DownloadController.php:113` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/DownloadController.php
+++ b/packages/blocks/Controllers/DownloadController.php
@@ -113 +113 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/InvoiceController.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/InvoiceController.php
+++ b/packages/blocks/Controllers/InvoiceController.php
@@ -59 +59 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/LicenseController.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/LicenseController.php
+++ b/packages/blocks/Controllers/LicenseController.php
@@ -63 +63 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

### ⚫ XSS — `packages/blocks/Controllers/OrderController.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/OrderController.php
+++ b/packages/blocks/Controllers/OrderController.php
@@ -58 +58 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/OrderController.php:106` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/OrderController.php
+++ b/packages/blocks/Controllers/OrderController.php
@@ -106 +106 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/PaymentMethodController.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/PaymentMethodController.php
+++ b/packages/blocks/Controllers/PaymentMethodController.php
@@ -155 +155 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) );  // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/SubscriptionController.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/SubscriptionController.php
+++ b/packages/blocks/Controllers/SubscriptionController.php
@@ -110 +110 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/SubscriptionController.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/SubscriptionController.php
+++ b/packages/blocks/Controllers/SubscriptionController.php
@@ -158 +158 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/SubscriptionController.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/SubscriptionController.php
+++ b/packages/blocks/Controllers/SubscriptionController.php
@@ -273 +273 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/SubscriptionController.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/SubscriptionController.php
+++ b/packages/blocks/Controllers/SubscriptionController.php
@@ -386 +386 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/SubscriptionController.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/SubscriptionController.php
+++ b/packages/blocks/Controllers/SubscriptionController.php
@@ -472 +472 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/SubscriptionController.php:531` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/SubscriptionController.php
+++ b/packages/blocks/Controllers/SubscriptionController.php
@@ -531 +531 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( add_query_arg( [ 'tab' => $this->getTab() ], remove_query_arg( array_keys( $_GET ) ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/SubscriptionController.php:608` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/SubscriptionController.php
+++ b/packages/blocks/Controllers/SubscriptionController.php
@@ -608 +608 @@
+				// FIX: esc_html( $back_url )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( $back_url ); ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/SubscriptionController.php:675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/SubscriptionController.php
+++ b/packages/blocks/Controllers/SubscriptionController.php
@@ -675 +675 @@
+				// FIX: esc_html( $back_url )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( $back_url ); ?>">
```

### ⚫ XSS — `packages/blocks/Controllers/UserController.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/blocks/Controllers/UserController.php
+++ b/packages/blocks/Controllers/UserController.php
@@ -60 +60 @@
+				// FIX: esc_html( $back )   /* or esc_attr / wp_kses_post depending on context */
 				<sc-breadcrumb href="<?php echo esc_url( $back ); ?>">
```

### ⚫ BROKEN_ACCESS_CONTROL — `app/src/Settings/SettingService.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:sc_dismiss_modern_view_intro`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax handleDismissModernViewIntro() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          surecart
Version:         4.6.2
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 44
Root Cause:      update_option( 'sc_uninstall', $request->get_param( 'uninstall' ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
