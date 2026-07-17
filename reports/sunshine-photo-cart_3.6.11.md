# Vulnerability Scan Report — `sunshine-photo-cart` v3.6.11

- Generated: 2026-07-17 05:19:57Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1116f62bc7b85b7986342d2708ab7ca310ad60cd88da8d0bd4ef8e17b6703742`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 9 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/admin/install.php:666` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/install.php
+++ b/includes/admin/install.php
@@ -666 +666 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response     = wp_remote_post( 'https://www.sunshinephotocart.com/wp-json/gh/v4/webhooks/121-webhook-listener?token=t5YM9nJ', $args );
```

### 🟡 SQLI — `includes/admin/options/payment-methods.php:134` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/options/payment-methods.php
+++ b/includes/admin/options/payment-methods.php
@@ -134 +134 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '%{$id}'" );
```

### 🟡 SQLI — `includes/admin/options/shipping-methods.php:225` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/options/shipping-methods.php
+++ b/includes/admin/options/shipping-methods.php
@@ -225 +225 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '%{$instance_id}'" );
```

### 🟡 DESERIALIZE — `includes/admin/sunshine-order.php:917` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/sunshine-order.php
+++ b/includes/admin/sunshine-order.php
@@ -917 +917 @@
+// FIX: json_decode($meta_items) OR unserialize($meta_items, ['allowed_classes' => false])
 $meta_items = maybe_unserialize( get_post_meta( $order->get_id(), 'cart', true ) );
```

### 🔵 XSS — `includes/admin/options/emails.php:82` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/options/emails.php
+++ b/includes/admin/options/emails.php
@@ -82 +82 @@
+	// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 	sunshine_log( 'sunshine_active_emails_toggle: ' . print_r( $_REQUEST, true ) );
```

### 🔵 XSS — `includes/functions/modal.php:7` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/functions/modal.php
+++ b/includes/functions/modal.php
@@ -7 +7 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		SPC()->log( 'Failed modal security check' . ': ' . print_r( $_POST, 1 ) );
```

### 🔵 XSS — `includes/functions/modal.php:19` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/functions/modal.php
+++ b/includes/functions/modal.php
@@ -19 +19 @@
+		// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 		SPC()->log( 'Failed modal security check' . ': ' . print_r( $_POST, 1 ) );
```

### ⚪ RCE — `includes/admin/class-admin-meta-box.php:264` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-meta-box.php
+++ b/includes/admin/class-admin-meta-box.php
@@ -264 +264 @@
+							// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $meta_value ) + allowlist
 							$meta_value = call_user_func( $field['callback'], $meta_value );
```

### ⚪ DESERIALIZE — `includes/admin/class-admin-meta-box.php:292` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-meta-box.php
+++ b/includes/admin/class-admin-meta-box.php
@@ -292 +292 @@
+		// FIX: json_decode($meta_value) OR unserialize($meta_value, ['allowed_classes' => false])
 		$meta_value = maybe_unserialize( get_post_meta( $post->ID, $meta_key, true ) );
```

### ⚪ LFI — `includes/admin/class-admin.php:1203` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin.php
+++ b/includes/admin/class-admin.php
@@ -1203 +1203 @@
+				// FIX: use an allowlist; validate_file($post_id) and restrict to a known base dir
 				$post_id = intval( $_POST['post_ID'] ); // Saving attachment doesn't include it in the args for some reason, so we check the post data.
```

### ⚪ PATH_TRAVERSAL — `includes/admin/sunshine-gallery.php:1762` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `rename`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/admin/sunshine-gallery.php
+++ b/includes/admin/sunshine-gallery.php
@@ -1762 +1762 @@
+		// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 		if ( @rename( $file, $original_new_path ) ) {
```

### ⚪ LFI — `includes/payment-methods/paypal-legacy.php:241` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/payment-methods/paypal-legacy.php
+++ b/includes/payment-methods/paypal-legacy.php
@@ -241 +241 @@
+			// FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
 			$raw_post_data  = file_get_contents( 'php://input' );
```

### ⚪ XSS — `includes/payment-methods/stripe.php:408` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/payment-methods/stripe.php
+++ b/includes/payment-methods/stripe.php
@@ -408 +408 @@
+			// FIX: esc_html( $result['error'] )   /* or esc_attr / wp_kses_post depending on context */
 			SPC()->log( 'Stripe payment error: ' . print_r( $result['error'], true ) );
```

### ⚪ XSS — `includes/payment-methods/stripe.php:418` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/payment-methods/stripe.php
+++ b/includes/payment-methods/stripe.php
@@ -418 +418 @@
+		// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 		SPC()->log( 'Stripe payment result logged: ' . print_r( $result, true ) );
```

### ⚪ LFI — `includes/payment-methods/stripe.php:2562` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/payment-methods/stripe.php
+++ b/includes/payment-methods/stripe.php
@@ -2562 +2562 @@
+		// FIX: use an allowlist; validate_file($payload) and restrict to a known base dir
 		$payload        = file_get_contents( 'php://input' );
```

### ⚪ XSS — `includes/payment-methods/stripe.php:2566` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/payment-methods/stripe.php
+++ b/includes/payment-methods/stripe.php
@@ -2566 +2566 @@
+		// FIX: esc_html( $payload )   /* or esc_attr / wp_kses_post depending on context */
 		SPC()->log( 'Processing Stripe webhook with payload: ' . print_r( $payload, true ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-notices.php:12` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sunshine_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss() writes state with no capability/nonce guard (any logged-in user). Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/payment-methods/paypal.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sunshine_checkout_paypal_approve`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax entry 'sunshine_checkout_paypal_approve' -> approve() (handler not resolved in-file; review authorization)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/admin/class-admin-meta-box.php:623` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-meta-box.php
+++ b/includes/admin/class-admin-meta-box.php
@@ -623 +623 @@
+					// FIX: esc_html( $meta_key )   /* or esc_attr / wp_kses_post depending on context */
 					<input type="text" name="<?php echo esc_attr( $meta_key ); ?>" class="color" value="<?php echo esc_attr( $meta_value ); ?>" />
```

### ⚫ XSS — `includes/admin/class-admin-quick-bulk-edit.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-quick-bulk-edit.php
+++ b/includes/admin/class-admin-quick-bulk-edit.php
@@ -164 +164 @@
+				// FIX: esc_html( $field['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<span data-field="' . esc_attr( $field['id'] ) . '" data-value="' . esc_attr( $value ) . '"></span>';
```

### ⚫ XSS — `includes/admin/class-admin-quick-bulk-edit.php:201` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-admin-quick-bulk-edit.php
+++ b/includes/admin/class-admin-quick-bulk-edit.php
@@ -201 +201 @@
+				// FIX: esc_html( $mode )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="hidden" name="sunshine_qbe_mode" value="<?php echo esc_attr( $mode ); ?>" />
```

### ⚫ XSS — `includes/admin/options/taxes.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/options/taxes.php
+++ b/includes/admin/options/taxes.php
@@ -242 +242 @@
+		// FIX: esc_html( $states )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode( $states );
```

### ⚫ XSS — `includes/admin/reports.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/reports.php
+++ b/includes/admin/reports.php
@@ -124 +124 @@
+						// FIX: esc_html( $key )   /* or esc_attr / wp_kses_post depending on context */
 						<li id="sunshine-page--nav--<?php echo esc_attr( $key ); ?>" <?php echo ( $key === $report ) ? ' class="sunshine-page--nav--active"' : ''; ?>><a href="<?php echo esc_url( $url ); ?>"><?php echo esc_html( $label ); ?></a></li>
```

### ⚫ XSS — `includes/functions/template.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions/template.php
+++ b/includes/functions/template.php
@@ -13 +13 @@
+		// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 		echo esc_url( $url );
```

### ⚫ XSS — `includes/functions/template.php:887` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/functions/template.php
+++ b/includes/functions/template.php
@@ -887 +887 @@
+			// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 			<a href="<?php echo esc_url( $url ); ?>"><?php echo sprintf( esc_html__( 'Return to gallery "%s"', 'sunshine-photo-cart' ), esc_html( $gallery->get_name() ) ); ?></a> // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### ⚫ XSS — `templates/account/login.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/login.php
+++ b/templates/account/login.php
@@ -31 +31 @@
+			// FIX: esc_html( $_GET['redirect'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="redirect" value="<?php echo esc_url( $_GET['redirect'] ); ?>" />
```

### ⚫ XSS — `templates/account/signup.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/account/signup.php
+++ b/templates/account/signup.php
@@ -47 +47 @@
+		// FIX: esc_html( $_GET['redirect'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="redirect" value="<?php echo esc_url( $_GET['redirect'] ); ?>" />
```

### ⚫ XSS — `templates/admin/updates/3.php:124` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/updates/3.php
+++ b/templates/admin/updates/3.php
@@ -124 +124 @@
+// FIX: esc_html( $_GET['batch'] )   /* or esc_attr / wp_kses_post depending on context */
 const batch = <?php echo ( ! empty( $_GET['batch'] ) ) ? intval( $_GET['batch'] ) : 0; ?>;
```

### ⚫ XSS — `templates/shortcodes/search.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/shortcodes/search.php
+++ b/templates/shortcodes/search.php
@@ -13 +13 @@
+		// FIX: esc_html( $_GET['sunshine_search'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="search" name="sunshine_search" id="sunshine--search--field" required="required" value="<?php echo esc_attr( ( isset( $_GET['sunshine_search'] ) ) ? sanitize_text_field( $_GET['sunshine_search'] ) : '' ); ?>" />
```

---

```
======================================
Round Summary

Target:          sunshine-photo-cart
Version:         3.6.11
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      18  FalsePositives(x-verified): 11
Root Cause:      $response     = wp_remote_post( 'https://www.sunshinephotocart.com/wp-json/gh/v4
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
