# Vulnerability Scan Report — `wp-easycart` v5.9.1

- Generated: 2026-07-27 11:55:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2318f50ee4ed1c6284fd3854d73b3fd07a1f84aeec01b2b6d49ca79a6871d898`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 9 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🔵 inconclusive_authgated | 3 |
| 🟣 authz_review | 15 |
| ⚪ needs_review | 8 |
| ⚫ likely_false_positive | 264 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `admin/inc/wp_easycart_admin.php:241` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin.php
+++ b/admin/inc/wp_easycart_admin.php
@@ -241 +241 @@
+					// FIX: strip CR/LF and sanitize before header( $_GET['perpage'] )
 					setcookie( 'wpeasycart_admin_perpage', (int) $_GET['perpage'], time() + ( 3600 * 24 * 1 ), defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/', defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ? COOKIE_DOMAIN : '' );
```

### 🟠 XSS — `inc/classes/cart/ec_cartpage.php:7830` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7830 +7830 @@
+			// FIX: esc_html( $response_string )   /* or esc_attr / wp_kses_post depending on context */
 			$response_string = print_r( $_POST, true );
```

### 🟠 FILE_UPLOAD — `inc/classes/cart/ec_cartpage.php:9741` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_handle_upload`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_handle_upload with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches wp_handle_upload

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -9741 +9741 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$upload = wp_handle_upload( $_FILES[ $upload_field_name ], array( 'test_form' => false ) );
```

### 🟠 PATH_TRAVERSAL — `inc/classes/cart/ec_cartpage.php:9745` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches copy with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -9745 +9745 @@
+				// FIX: sanitize_file_name( basename( $upload['file'] ) ) + base-dir containment check
 				copy( $upload['file'], $copy_to );
```

### 🟠 PATH_TRAVERSAL — `inc/classes/cart/ec_cartpage.php:9746` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches unlink with no sanitizer/guard on the path. Dataflow: PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -9746 +9746 @@
+				// FIX: sanitize_file_name( basename( $upload['file'] ) ) + base-dir containment check
 				unlink( $upload['file'] );
```

### 🟡 LFI — `admin/inc/wp_easycart_admin_products.php:2300` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -2300 +2300 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file =  fopen( esc_url_raw( $file_path ), 'r' );
```

### 🟡 LFI — `admin/inc/wp_easycart_admin_users.php:581` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_users.php
+++ b/admin/inc/wp_easycart_admin_users.php
@@ -581 +581 @@
+// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 $file =  fopen( esc_url_raw( $file_path ), 'r' );
```

### 🟡 XSS — `admin/template/exporters/export-products-csv.php:183` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/template/exporters/export-products-csv.php
+++ b/admin/template/exporters/export-products-csv.php
@@ -183 +183 @@
+// FIX: esc_html( $data )   /* or esc_attr / wp_kses_post depending on context */
 echo $data; // Output to CSV, Data contains pre-escaped data.
```

### 🟡 LFI — `products/pics1/images.php:66` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/products/pics1/images.php
+++ b/products/pics1/images.php
@@ -66 +66 @@
+// FIX: use an allowlist; validate_file($resized) and restrict to a known base dir
 readfile($resized);
```

### 🟡 LFI — `products/pics2/images.php:66` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/products/pics2/images.php
+++ b/products/pics2/images.php
@@ -66 +66 @@
+// FIX: use an allowlist; validate_file($resized) and restrict to a known base dir
 readfile($resized);
```

### 🟡 LFI — `products/pics3/images.php:66` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/products/pics3/images.php
+++ b/products/pics3/images.php
@@ -66 +66 @@
+// FIX: use an allowlist; validate_file($resized) and restrict to a known base dir
 readfile($resized);
```

### 🟡 LFI — `products/pics4/images.php:66` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/products/pics4/images.php
+++ b/products/pics4/images.php
@@ -66 +66 @@
+// FIX: use an allowlist; validate_file($resized) and restrict to a known base dir
 readfile($resized);
```

### 🟡 LFI — `products/pics5/images.php:66` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/products/pics5/images.php
+++ b/products/pics5/images.php
@@ -66 +66 @@
+// FIX: use an allowlist; validate_file($resized) and restrict to a known base dir
 readfile($resized);
```

### 🟡 LFI — `products/swatches/images.php:66` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/products/swatches/images.php
+++ b/products/swatches/images.php
@@ -66 +66 @@
+// FIX: use an allowlist; validate_file($resized) and restrict to a known base dir
 readfile($resized);
```

### 🟢 XSS — `admin/inc/wp_easycart_admin_table_v2.php:1101` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table_v2.php
+++ b/admin/inc/wp_easycart_admin_table_v2.php
@@ -1101 +1101 @@
+// FIX: esc_html( $col_key )   /* or esc_attr / wp_kses_post depending on context */
 echo '<input type="checkbox" data-ss-col="' . $col_key . '"' . $checked . ( $always_on ? ' disabled' : '' ) . ' onchange="ecv2_toggle_ss_column(\'' . $col_key . '\', this.checked);" />';
```

### 🟢 RCE — `inc/aws/Aws/Credentials/CredentialProvider.php:583` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `shell_exec`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches shell_exec

**Suggested fix (diff):**

```diff
--- a/inc/aws/Aws/Credentials/CredentialProvider.php
+++ b/inc/aws/Aws/Credentials/CredentialProvider.php
@@ -583 +583 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $json ) + allowlist
 $json = shell_exec($credentialProcess);
```

### 🟢 XSS — `wpeasycart.php:9155` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9155 +9155 @@
+// FIX: esc_html( $redirect_page )   /* or esc_attr / wp_kses_post depending on context */
 wp_redirect( $redirect_page ); die();
```

### 🟢 XSS — `wpeasycart.php:9230` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9230 +9230 @@
+// FIX: esc_html( $redirect_page_auth )   /* or esc_attr / wp_kses_post depending on context */
 wp_redirect( $redirect_page_auth ); die();
```

### 🟢 XSS — `wpeasycart.php:9234` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9234 +9234 @@
+// FIX: esc_html( $redirect_page_not_auth )   /* or esc_attr / wp_kses_post depending on context */
 wp_redirect( $redirect_page_not_auth ); die();
```

### 🟢 XSS — `wpeasycart.php:9242` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches die/exit

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9242 +9242 @@
+// FIX: esc_html( $redirect_page )   /* or esc_attr / wp_kses_post depending on context */
 wp_redirect( $redirect_page ); die();
```

### 🔵 XSS — `admin/inc/wp_easycart_admin_orders.php:187` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_orders.php
+++ b/admin/inc/wp_easycart_admin_orders.php
@@ -187 +187 @@
+			// FIX: esc_html( $_GET['ec_admin_form_action'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( isset( $_GET['ec_admin_form_action'] ) && 'print-receipt' == $_GET['ec_admin_form_action'] ) {
```

### 🔵 XSS — `admin/inc/wp_easycart_admin_orders.php:200` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches print, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_orders.php
+++ b/admin/inc/wp_easycart_admin_orders.php
@@ -200 +200 @@
+			// FIX: esc_html( $_GET['ec_admin_form_action'] )   /* or esc_attr / wp_kses_post depending on context */
 			if ( isset( $_GET['ec_admin_form_action'] ) && 'print-packing-slip' == $_GET['ec_admin_form_action'] ) {
```

### 🔵 XSS — `inc/classes/cart/ec_cartpage.php:9331` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -9331 +9331 @@
+				// FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
 				$db->insert_response( 0, 0, "Google Recaptcha Response", print_r( $response, true ) );
```

### ⚪ XSS — `design/layout/base-responsive-v3/ec_cart.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_cart.php
+++ b/design/layout/base-responsive-v3/ec_cart.php
@@ -20 +20 @@
+		// FIX: esc_html( $_GET['ec_page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="ec_cart_breadcrumb<?php if( isset( $_GET['ec_page'] ) ){?> ec_inactive<?php }?>"><?php echo wp_easycart_language( )->get_text( 'cart', 'cart_title' ); ?></div>
```

### ⚪ XSS — `design/layout/base-responsive-v3/ec_cart.php:22` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_cart.php
+++ b/design/layout/base-responsive-v3/ec_cart.php
@@ -22 +22 @@
+		// FIX: esc_html( $_GET['ec_page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="ec_cart_breadcrumb<?php if( !isset( $_GET['ec_page'] ) || ( isset( $_GET['ec_page'] ) && $_GET['ec_page'] != "checkout_info" ) ){?> ec_inactive<?php }?>"><?php echo wp_easycart_language( )->get_text( 'cart', 'cart_checkout_details_title' ); ?></div>
```

### ⚪ XSS — `design/layout/base-responsive-v3/ec_cart.php:24` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_cart.php
+++ b/design/layout/base-responsive-v3/ec_cart.php
@@ -24 +24 @@
+		// FIX: esc_html( $_GET['ec_page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<div class="ec_cart_breadcrumb<?php if( !isset( $_GET['ec_page'] ) || ( isset( $_GET['ec_page'] ) && $_GET['ec_page'] != "checkout_payment" ) ){?> ec_inactive<?php }?>"><?php echo wp_easycart_language( )->get_text( 'cart', 'cart_submit_payment_title' ); ?></div>
```

### ⚪ XSS — `design/layout/base-responsive-v3/ec_color_widget.php:9` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_color_widget.php
+++ b/design/layout/base-responsive-v3/ec_color_widget.php
@@ -9 +9 @@
+       			// FIX: esc_html( $_GET['ec_optionitem_id'] )   /* or esc_attr / wp_kses_post depending on context */
        			<li class="ec_details_swatch ec_option ec_active<?php if( isset( $_GET['ec_optionitem_id'] ) && $_GET['ec_optionitem_id'] == $optionitem->optionitem_id ){ echo " ec_selected"; } ?>">
```

### ⚪ XSS — `inc/classes/cart/ec_cartpage.php:7956` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7956 +7956 @@
+				// FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
 				$db->insert_response( 0, 0, 'Google Recaptcha Response', print_r( $response, true ) );
```

### ⚪ XSS — `inc/classes/cart/ec_cartpage.php:8271` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -8271 +8271 @@
+				// FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
 				$db->insert_response( 0, 0, "Google Recaptcha Response", print_r( $response, true ) );
```

### ⚪ XSS — `wpeasycart.php:8510` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -8510 +8510 @@
+		// FIX: esc_html( $response_string )   /* or esc_attr / wp_kses_post depending on context */
 		$response_string = print_r( $_POST, true );
```

### ⚪ XSS — `wpeasycart.php:8672` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -8672 +8672 @@
+	// FIX: esc_html( $_GET['wpeasycarthook'] )   /* or esc_attr / wp_kses_post depending on context */
 	} else if ( isset( $_GET['wpeasycarthook'] ) && $_GET['wpeasycarthook'] == 'print-giftcard' ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `wpeasycart.php:3746` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ec_ajax_subscription_create_account`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler ec_ajax_subscription_create_account() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp-easycart-subscription-create-account-'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpeasycart.php:4341` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ec_ajax_save_checkout_info`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ec_ajax_save_checkout_info() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wp-easycart-save-checkout-info-'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpeasycart.php:3745` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_ajax_subscription_create_account`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Authenticated ajax ec_ajax_subscription_create_account() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `wpeasycart.php:4340` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_ajax_save_checkout_info`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ec_ajax_save_checkout_info() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin.php:4247` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_allow_tracking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ec_admin_ajax_allow_tracking() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin.php:4261` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_deny_tracking`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ec_admin_ajax_deny_tracking() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin.php:4271` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_close_review_us`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ec_admin_ajax_close_review_us() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin.php:4294` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_save_color_scheme`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ec_admin_ajax_save_color_scheme() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin.php:4390` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_save_terms_accepted`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ec_admin_ajax_save_terms_accepted() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin_orders.php:967` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_complete_order_duplicate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ec_admin_ajax_complete_order_duplicate() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin_products.php:3238` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_product_details_add_optionitem_quantity`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ec_admin_ajax_product_details_add_optionitem_quantity() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin_products.php:3277` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_product_details_update_optionitem_quantity`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ec_admin_ajax_product_details_update_optionitem_quantity() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin_products.php:3286` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_product_details_delete_optionitem_quantity`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ec_admin_ajax_product_details_delete_optionitem_quantity() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin_products.php:3335` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_product_details_add_role_price`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ec_admin_ajax_product_details_add_role_price() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/inc/wp_easycart_admin_products.php:3491` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ec_admin_ajax_get_optionitem_images_content`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax ec_admin_ajax_get_optionitem_images_content() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `inc/classes/gateway/ec_paypal.php:2058` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/inc/classes/gateway/ec_paypal.php
+++ b/inc/classes/gateway/ec_paypal.php
@@ -2058 +2058 @@
+			// FIX: wp_safe_redirect( wp_validate_redirect( $cart_page, home_url() ) )
 			wp_redirect( $cart_page . $permalink_divider . "ec_page=checkout_payment&PID=" . preg_replace( "/[^A-Za-z0-9\-]/", '', sanitize_text_field( $_GET['paymentID'] ) ) . '&PYID=' . preg_replace( "/[^A-Za-z0-9\-]/", '', sanitize_text_field( $_GET['payerID'] ) ) . '&PMETH=' . preg_replace( "/[^A-Za-z0-9\_]/", '', $json->payer->payment_method ) );
```

### ⚫ OPEN_REDIRECT — `inc/ec_config.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/inc/ec_config.php
+++ b/inc/ec_config.php
@@ -17 +17 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 		header( 'Location: ' . sanitize_text_field( $_SERVER['REQUEST_URI'] ) );
```

### ⚫ OPEN_REDIRECT — `inc/ec_config.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/inc/ec_config.php
+++ b/inc/ec_config.php
@@ -27 +27 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 		header( 'Location: ' . strtok( sanitize_text_field( $_SERVER['REQUEST_URI'] ), '?' ) );
```

### ⚫ OPEN_REDIRECT — `inc/ec_config.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/inc/ec_config.php
+++ b/inc/ec_config.php
@@ -37 +37 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 		header( 'Location: ' . sanitize_text_field( $_SERVER['REQUEST_URI'] ) );
```

### ⚫ OPEN_REDIRECT — `inc/ec_config.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches header_location with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/inc/ec_config.php
+++ b/inc/ec_config.php
@@ -43 +43 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER['REQUEST_URI'], home_url() ) )
 		header( 'Location: ' . preg_replace( "/eccurrency\=[a-zA-Z]+/m", "", sanitize_text_field( $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_product_table.php:2027` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_product_table.php
+++ b/admin/inc/wp_easycart_admin_product_table.php
@@ -2027 +2027 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results(
```

### ⚫ SQLI — `admin/template/exporters/export-products-csv.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/template/exporters/export-products-csv.php
+++ b/admin/template/exporters/export-products-csv.php
@@ -32 +32 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### ⚫ OPEN_REDIRECT — `wpeasycart.php:9155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9155 +9155 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_page, home_url() ) )
 wp_redirect( $redirect_page ); die();
```

### ⚫ OPEN_REDIRECT — `wpeasycart.php:9230` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9230 +9230 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_page_auth, home_url() ) )
 wp_redirect( $redirect_page_auth ); die();
```

### ⚫ OPEN_REDIRECT — `wpeasycart.php:9234` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9234 +9234 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_page_not_auth, home_url() ) )
 wp_redirect( $redirect_page_not_auth ); die();
```

### ⚫ OPEN_REDIRECT — `wpeasycart.php:9242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9242 +9242 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect_page, home_url() ) )
 wp_redirect( $redirect_page ); die();
```

### ⚫ LFI — `wpeasycart.php:7904` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -7904 +7904 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = @file_get_contents('php://input');
```

### ⚫ LFI — `wpeasycart.php:8331` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -8331 +8331 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = @file_get_contents('php://input');
```

### ⚫ LFI — `wpeasycart.php:8585` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -8585 +8585 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = @file_get_contents('php://input');
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_category.php:494` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_category.php
+++ b/admin/inc/wp_easycart_admin_category.php
@@ -494 +494 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_category( is_active, featured_category, category_name, parent_id, image, short_description, priority ) VALUES( %d, %d, %s, %d, %s, %s, %d )', $is_active, $featured_category, $category_name, $parent_id, $image, $short_description, $priority ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_category.php:538` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_category.php
+++ b/admin/inc/wp_easycart_admin_category.php
@@ -538 +538 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( 'UPDATE ec_category SET is_active = %d, category_name = %s, post_id = %d, parent_id = %d, short_description = %s, image = %s, featured_category = %d, priority = %d WHERE category_id = %d', $is_active, $category_name, $post_id, $parent_id, $short_description, $image, $featured_category, $priority, $category_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_category.php:758` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_category.php
+++ b/admin/inc/wp_easycart_admin_category.php
@@ -758 +758 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $category_id )   /* never interpolate raw */
 				$category_id = $wpdb->get_var( $wpdb->prepare( 'SELECT category_id FROM ec_categoryitem WHERE categoryitem_id = %d', (int) $bulk_ids[0] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_checkout.php:128` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_checkout.php
+++ b/admin/inc/wp_easycart_admin_checkout.php
@@ -128 +128 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'ALTER TABLE ec_order AUTO_INCREMENT = %d', wp_easycart_admin_verification()->filter_int( sanitize_text_field( $_POST['val'] ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_category.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_category.php
+++ b/admin/inc/wp_easycart_admin_details_category.php
@@ -41 +41 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT  ec_category.*, ' . $wpdb->prefix . 'posts.guid, ' . $wpdb->prefix . 'posts.post_excerpt FROM ec_category LEFT JOIN ' . $wpdb->prefix . 'posts ON ' . $wpdb->prefix . 'posts.ID = ec_category.post_id WHERE ec_category.category_id = %d', ( ( isset( $_GET['category_id'] ) ) ? (int) $_GET['category_id'] : 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_category_product.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_category_product.php
+++ b/admin/inc/wp_easycart_admin_details_category_product.php
@@ -31 +31 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $this->wpdb->get_row( $this->wpdb->prepare( 'SELECT ec_categoryitem.* FROM ec_categoryitem WHERE categoryitem_id = %d', (int) ( $_GET['categoryitem_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_country.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_country.php
+++ b/admin/inc/wp_easycart_admin_details_country.php
@@ -37 +37 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT ec_country.* FROM ec_country WHERE id_cnt = %d', (int) ( $_GET['id_cnt'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_logging.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_logging.php
+++ b/admin/inc/wp_easycart_admin_details_logging.php
@@ -36 +36 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT ec_response.* FROM ec_response WHERE response_id = %d', (int) ( $_GET['response_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_manufacturer.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_manufacturer.php
+++ b/admin/inc/wp_easycart_admin_details_manufacturer.php
@@ -35 +35 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $this->wpdb->get_row( $this->wpdb->prepare( 'SELECT ec_manufacturer.*, ' . $this->wpdb->prefix . 'posts.guid, ' . $this->wpdb->prefix . 'posts.post_excerpt FROM ec_manufacturer LEFT JOIN ' . $this->wpdb->prefix . 'posts ON ' . $this->wpdb->prefix . 'posts.ID = ec_manufacturer.post_id WHERE manufacturer_id = %d', (int) ( $_GET['manufacturer_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_menulevel1.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_menulevel1.php
+++ b/admin/inc/wp_easycart_admin_details_menulevel1.php
@@ -40 +40 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT ec_menulevel1.*, ' . $wpdb->prefix . 'posts.guid, ' . $wpdb->prefix . 'posts.post_excerpt FROM ec_menulevel1 LEFT JOIN ' . $wpdb->prefix . 'posts ON ' . $wpdb->prefix . 'posts.ID = ec_menulevel1.post_id WHERE menulevel1_id = %d', (int) ( $_GET['menulevel1_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_menulevel2.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_menulevel2.php
+++ b/admin/inc/wp_easycart_admin_details_menulevel2.php
@@ -39 +39 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $this->wpdb->get_row( $this->wpdb->prepare( 'SELECT ec_menulevel2.*, ' . $this->wpdb->prefix . 'posts.guid, ' . $this->wpdb->prefix . 'posts.post_excerpt FROM ec_menulevel2  LEFT JOIN ' . $this->wpdb->prefix . 'posts ON ' . $this->wpdb->prefix . 'posts.ID = ec_menulevel2.post_id WHERE menulevel2_id = %d', (int) ( $_GET['menulevel2_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_menulevel3.php:38` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_menulevel3.php
+++ b/admin/inc/wp_easycart_admin_details_menulevel3.php
@@ -38 +38 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT ec_menulevel3.*, ' . $wpdb->prefix . 'posts.guid, ' . $wpdb->prefix . 'posts.post_excerpt FROM ec_menulevel3 LEFT JOIN ' . $wpdb->prefix . 'posts ON ' . $wpdb->prefix . 'posts.ID = ec_menulevel3.post_id WHERE menulevel3_id = %d', (int) ( $_GET['menulevel3_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_option.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_option.php
+++ b/admin/inc/wp_easycart_admin_details_option.php
@@ -42 +42 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT ec_option.* FROM ec_option WHERE option_id = %d', (int) ( $_GET['option_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_optionitem.php:64` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_optionitem.php
+++ b/admin/inc/wp_easycart_admin_details_optionitem.php
@@ -64 +64 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 			$this->option = $wpdb->get_row( $wpdb->prepare( 'SELECT ec_option.* FROM ec_option WHERE option_id = %d', (int) $_GET['option_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_optionitem.php:71` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_optionitem.php
+++ b/admin/inc/wp_easycart_admin_details_optionitem.php
@@ -71 +71 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( ( ( isset( $_GET['optionitem_id'] ) ) ? $wpdb->get_row( $wpdb->prepare( 'SELECT ec_optionitem.* FROM ec_optionitem WHERE optionitem_id = %d', (int) $_GET['optionitem_id'] ) ) : 0 ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_perpage.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_perpage.php
+++ b/admin/inc/wp_easycart_admin_details_perpage.php
@@ -31 +31 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $this->wpdb->get_row( $this->wpdb->prepare( 'SELECT ec_perpage.* FROM ec_perpage WHERE perpage_id = %d', (int) ( $_GET['perpage_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_pricepoint.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_pricepoint.php
+++ b/admin/inc/wp_easycart_admin_details_pricepoint.php
@@ -36 +36 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT ec_pricepoint.* FROM ec_pricepoint WHERE pricepoint_id = %d', (int) ( $_GET['pricepoint_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_review.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_review.php
+++ b/admin/inc/wp_easycart_admin_details_review.php
@@ -41 +41 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT ec_review.* FROM ec_review WHERE review_id = %d', (int) ( $_GET['review_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_states.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_states.php
+++ b/admin/inc/wp_easycart_admin_details_states.php
@@ -37 +37 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT ec_state.* FROM ec_state WHERE id_sta = %d', (int) ( $_GET['id_sta'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_subscribers.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_subscribers.php
+++ b/admin/inc/wp_easycart_admin_details_subscribers.php
@@ -34 +34 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT ec_subscriber.* FROM ec_subscriber WHERE subscriber_id = %d', (int) ( $_GET['subscriber_id'] ?? 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_user.php:76` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_user.php
+++ b/admin/inc/wp_easycart_admin_details_user.php
@@ -76 +76 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $user )   /* never interpolate raw */
 		$user = $wpdb->get_row( $wpdb->prepare( 'SELECT ec_user.* FROM ec_user WHERE user_id = %d', (int) $_GET['user_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_details_user_role.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_details_user_role.php
+++ b/admin/inc/wp_easycart_admin_details_user_role.php
@@ -34 +34 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
 		$record = $this->load_record( $wpdb->get_row( $wpdb->prepare( 'SELECT ec_role.* FROM ec_role WHERE role_id = %d', ( ( isset( $_GET['role_id'] ) ) ? (int) $_GET['role_id'] : 0 ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_option.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_option.php
+++ b/admin/inc/wp_easycart_admin_option.php
@@ -250 +250 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_option( option_name, option_label, option_type, option_required, option_error_text, option_meta ) VALUES( %s, %s, %s, %d, %s, %s )', $option_name, $option_label, $option_type, $option_required, $option_error_text, maybe_serialize( $option_meta ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_option.php:316` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_option.php
+++ b/admin/inc/wp_easycart_admin_option.php
@@ -316 +316 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( 'UPDATE ec_option SET option_id = %s, option_name = %s, option_label = %s, option_type = %s, option_required = %s, option_error_text = %s, option_meta = %s WHERE option_id = %s', $option_id, $option_name, $option_label, $option_type, $option_required, $option_error_text, maybe_serialize( $option_meta ), $option_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_option.php:578` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_option.php
+++ b/admin/inc/wp_easycart_admin_option.php
@@ -578 +578 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_optionitem( option_id, optionitem_name, optionitem_enable_custom_price_label, optionitem_custom_price_label, optionitem_price, optionitem_price_onetime, optionitem_price_override, optionitem_price_multiplier, optionitem_price_per_character, optionitem_weight, optionitem_weight_onetime, optionitem_weight_override, optionitem_weight_multiplier, optionitem_order, optionitem_icon, optionitem_initial_value, optionitem_model_number, optionitem_allow_download, optionitem_disallow_shipping, optionitem_initially_selected, optionitem_download_override_file, optionitem_download_addition_file ) VALUES( %d, %s, %d, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %d, %s, %s, %s, %d, %d, %d, %s, %s )', $option_id, $optionitem_name, $optionitem_enable_custom_price_label, $optionitem_custom_price_label, $optionitem_price, $optionitem_price_onetime, $optionitem_price_override, $optionitem_price_multiplier, $optionitem_price_per_character, $optionitem_weight, $optionitem_weight_onetime, $optionitem_weight_override, $optionitem_weight_multiplier, $optionitem_order, $optionitem_icon, $optionitem_initial_value, $optionitem_model_number, $optionitem_allow_download, $optionitem_disallow_shipping, $optionitem_initially_selected, $optionitem_download_override_file, $optionitem_download_addition_file ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_option.php:658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_option.php
+++ b/admin/inc/wp_easycart_admin_option.php
@@ -658 +658 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( 'UPDATE ec_optionitem SET optionitem_id = %d, option_id = %d, optionitem_name = %s, optionitem_enable_custom_price_label = %d, optionitem_custom_price_label = %s, optionitem_price = %s, optionitem_price_onetime = %s, optionitem_price_override = %s, optionitem_price_multiplier = %s, optionitem_price_per_character = %s, optionitem_weight = %s, optionitem_weight_onetime = %s, optionitem_weight_override = %s, optionitem_weight_multiplier = %s, optionitem_order = %d, optionitem_icon = %s, optionitem_initial_value = %s, optionitem_model_number = %s, optionitem_allow_download = %d, optionitem_disallow_shipping = %d, optionitem_initially_selected = %d, optionitem_download_override_file = %s, optionitem_download_addition_file = %s WHERE optionitem_id = %d', $optionitem_id, $option_id, $optionitem_name, $optionitem_enable_custom_price_label, $optionitem_custom_price_label, $optionitem_price, $optionitem_price_onetime, $optionitem_price_override, $optionitem_price_multiplier, $optionitem_price_per_character, $optionitem_weight, $optionitem_weight_onetime, $optionitem_weight_override, $optionitem_weight_multiplier, $optionitem_order, $optionitem_icon, $optionitem_initial_value, $optionitem_model_number, $optionitem_allow_download, $optionitem_disallow_shipping, $optionitem_initially_selected, $optionitem_download_override_file, $optionitem_download_addition_file, $optionitem_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_option.php:732` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_option.php
+++ b/admin/inc/wp_easycart_admin_option.php
@@ -732 +732 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $option_id )   /* never interpolate raw */
 				$option_id = $wpdb->get_var( $wpdb->prepare( 'SELECT option_id FROM ec_optionitem WHERE optionitem_id = %d', (int) $bulk_ids[0] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_orders.php:670` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_orders.php
+++ b/admin/inc/wp_easycart_admin_orders.php
@@ -670 +670 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $order )   /* never interpolate raw */
 					$order = $wpdb->get_row( $wpdb->prepare( 'SELECT order_id, tracking_number, shipping_carrier FROM ec_order WHERE order_id = %d', (int) $_GET['bulk'][ $i ] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_orders.php:675` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_orders.php
+++ b/admin/inc/wp_easycart_admin_orders.php
@@ -675 +675 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $order )   /* never interpolate raw */
 				$order = $wpdb->get_row( $wpdb->prepare( 'SELECT order_id, tracking_number, shipping_carrier FROM ec_order WHERE order_id = %d', (int) $_GET['bulk'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_orders.php:679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_orders.php
+++ b/admin/inc/wp_easycart_admin_orders.php
@@ -679 +679 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $order )   /* never interpolate raw */
 				$order = $wpdb->get_row( $wpdb->prepare( 'SELECT order_id, tracking_number, shipping_carrier FROM ec_order WHERE order_id = %d', (int) $_GET['order_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_orders.php:1006` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_orders.php
+++ b/admin/inc/wp_easycart_admin_orders.php
@@ -1006 +1006 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $users )   /* never interpolate raw */
 	$users = $wpdb->get_results( $wpdb->prepare( 'SELECT CONCAT( ec_user.last_name, ", ", ec_user.first_name, "(", ec_user.user_id, ")" ) AS text, user_id AS id FROM ec_user WHERE last_name LIKE %s OR first_name LIKE %s ORDER BY last_name ASC, first_name ASC LIMIT 100', '%' . sanitize_text_field( wp_unslash( $_POST['q'] ) ) . '%', '%' . sanitize_text_field( wp_unslash( $_POST['q'] ) ) . '%' ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_orders.php:1038` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_orders.php
+++ b/admin/inc/wp_easycart_admin_orders.php
@@ -1038 +1038 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $users )   /* never interpolate raw */
 	$users = $wpdb->get_results( $wpdb->prepare( 'SELECT download_id AS text, download_id AS id FROM ec_download WHERE download_id LIKE %s ORDER BY download_id ASC LIMIT 100', '%' . sanitize_text_field( wp_unslash( $_POST['q'] ) ) . '%', (int) $_POST['page'] - 1 ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1138 +1138 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'INSERT INTO ' . $wpdb->prefix . 'posts( post_content, post_status, post_title, post_name, guid, post_type, post_excerpt, post_date, post_date_gmt, post_modified, post_modified_gmt, comment_status ) VALUES( %s, %s, %s, %s, %s, %s, %s, NOW(), UTC_TIMESTAMP(), NOW(), UTC_TIMESTAMP(), "closed" )', '[ec_store modelnumber="' . $sku . '"]', $post_status, wp_easycart_language()->convert_text( $title ), $post_slug, $guid, 'ec_store', '' ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1143 +1143 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_product( activate_in_store, show_on_startup, title, model_number, manufacturer_id, price, image1, post_id, use_advanced_optionset, use_both_option_types, option_id_1, option_id_2, option_id_3, option_id_4, option_id_5, is_shippable, weight, length, width, height, is_taxable, vat_rate, show_stock_quantity, stock_quantity, use_optionitem_quantity_tracking, is_giftcard, is_download, is_donation, is_subscription_item, is_deconetwork, inquiry_mode, catalog_mode, is_restaurant_type, is_preorder_type ) VALUES( %d, %d, %s, %s, %d, %s, %s, %d, %d, 1, %d, %d, %d, %d, %d, %d, %s, %s, %s, %s, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d, %d )', $activate_in_store, $show_on_startup, $title, $sku, $manufacturer, $price, $image, $post_id, $use_advanced_optionset, $option1, $option2, $option3, $option4, $option5, $is_shippable, $weight, $length, $width, $height, $is_taxable, $vat_rate, $show_stock_quantity, $stock_quantity, $use_optionitem_quantity_tracking, $is_giftcard, $is_download, $is_donation, $is_subscription, $is_deconetwork, $is_inquiry, $is_seasonal, $is_restaurant_item, $is_preorder_item ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1251` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1251 +1251 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 						$wpdb->query( $wpdb->prepare( 'UPDATE ec_product SET activate_in_store = %d, title = %s, model_number = %s, manufacturer_id = %d, price = %s, description = %s WHERE product_id = %d', $activate_in_store, $title, $model_number, $manufacturer_id, $price, $description, $product_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1290` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1290 +1290 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 							$wpdb->query( $wpdb->prepare( 'UPDATE ' . $wpdb->prefix . 'posts SET post_content = %s, post_status = %s, post_title = %s, post_name = %s, guid = %s, post_excerpt = %s, post_modified = NOW(), post_modified_gmt = UTC_TIMESTAMP() WHERE ID = %d', '[ec_store modelnumber="' . $model_number . '"]', $status, wp_easycart_language()->convert_text( $title ), $post_slug, $guid, $description, $product_row->post_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1293` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1293 +1293 @@
+							// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 							$wpdb->query( $wpdb->prepare( 'INSERT INTO ' . $wpdb->prefix . 'posts( post_content, post_status, post_title, post_name, guid, post_type, post_excerpt, post_date, post_date_gmt, post_modified, post_modified_gmt, comment_status ) VALUES( %s, %s, %s, %s, %s, %s, %s, NOW(), UTC_TIMESTAMP(), NOW(), UTC_TIMESTAMP(), "closed" )', '[ec_store modelnumber="' . $model_number . '"]', $status, wp_easycart_language()->convert_text( $title ), $post_slug, $guid, 'ec_store', $description ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1383` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1383 +1383 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 						$wpdb->query( $wpdb->prepare( 'INSERT INTO ' . $wpdb->prefix . 'posts( post_content, post_status, post_title, post_name, guid, post_type, post_excerpt, post_date, post_date_gmt, post_modified, post_modified_gmt, comment_status ) VALUES( %s, %s, %s, %s, %s, %s, %s, NOW(), UTC_TIMESTAMP(), NOW(), UTC_TIMESTAMP(), "closed" )', '[ec_store modelnumber="' . $model_number . '"]', $status, wp_easycart_language()->convert_text( $title ), $post_slug, $guid, 'ec_store', $description ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1388 +1388 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 						$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_product( activate_in_store, title, model_number, manufacturer_id, price, description, post_id, show_on_startup, show_stock_quantity ) VALUES( %d, %s, %s, %d, %s, %s, %d, 1, 0 )', $activate_in_store, $title, $model_number, $manufacturer_id, $price, $description, $post_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1782` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1782 +1782 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_product SET list_price = %s, show_custom_price_range = %d, price_range_low = %s, price_range_high = %s, login_for_pricing = %s, login_for_pricing_user_level = %s, login_for_pricing_label = %s, enable_price_label = %d, replace_price_label = %d, custom_price_label = %s WHERE product_id = %d', $list_price, $show_custom_price_range, $price_range_low, $price_range_high, $login_for_pricing, $login_for_pricing_user_level, $login_for_pricing_label, $enable_price_label, $replace_price_label, $custom_price_label, $product_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1872` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1872 +1872 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_product SET is_shippable = %d, exclude_shippable_calculation = %d, ship_to_billing = %d, allow_backorders = %d, backorder_fill_date = %s, handling_price = %s, handling_price_each = %s, shipping_restriction = %d WHERE product_id = %d', $is_shippable, $exclude_shippable_calculation, $ship_to_billing, $allow_backorders, $backorder_fill_date, $handling_price, $handling_price_each, $shipping_restriction, $product_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1886` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1886 +1886 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_product SET short_description = %s WHERE product_id = %d', $short_description, $product_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1903` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1903 +1903 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_product SET specifications = %s, use_specifications = %d WHERE product_id = %d', $specifications, $use_specifications, $product_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1916` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1916 +1916 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_product SET order_completed_note = %s WHERE product_id = %d', $order_completed_note, $product_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1929` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1929 +1929 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_product SET order_completed_email_note = %s WHERE product_id = %d', $order_completed_email_note, $product_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:1942` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -1942 +1942 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_product SET order_completed_details_note = %s WHERE product_id = %d', $order_completed_details_note, $product_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3498` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3498 +3498 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $optionitems )   /* never interpolate raw */
 	$optionitems = $wpdb->get_results( $wpdb->prepare( 'SELECT ec_optionitem.*, ec_optionitemimage.image1, ec_optionitemimage.image2, ec_optionitemimage.image3, ec_optionitemimage.image4, ec_optionitemimage.image5 FROM ec_optionitem LEFT JOIN ec_optionitemimage ON ( ec_optionitemimage.optionitem_id = ec_optionitem.optionitem_id AND ec_optionitemimage.product_id = %d ) WHERE option_id = %d ORDER BY optionitem_order ASC', (int) $_POST['product_id'], (int) $_POST['option_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3583` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3583 +3583 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $optionitems1 )   /* never interpolate raw */
 		$optionitems1 = $wpdb->get_results( $wpdb->prepare( 'SELECT ec_optionitem.* FROM ec_optionitem WHERE option_id = %d ORDER BY optionitem_order ASC', (int) $_POST['option1'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3585` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3585 +3585 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $optionitems2 )   /* never interpolate raw */
 		$optionitems2 = $wpdb->get_results( $wpdb->prepare( 'SELECT ec_optionitem.* FROM ec_optionitem WHERE option_id = %d ORDER BY optionitem_order ASC', (int) $_POST['option2'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3587` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3587 +3587 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $optionitems3 )   /* never interpolate raw */
 		$optionitems3 = $wpdb->get_results( $wpdb->prepare( 'SELECT ec_optionitem.* FROM ec_optionitem WHERE option_id = %d ORDER BY optionitem_order ASC', (int) $_POST['option3'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3589` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3589 +3589 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $optionitems4 )   /* never interpolate raw */
 		$optionitems4 = $wpdb->get_results( $wpdb->prepare( 'SELECT ec_optionitem.* FROM ec_optionitem WHERE option_id = %d ORDER BY optionitem_order ASC', (int) $_POST['option4'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3591` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3591 +3591 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $optionitems5 )   /* never interpolate raw */
 		$optionitems5 = $wpdb->get_results( $wpdb->prepare( 'SELECT ec_optionitem.* FROM ec_optionitem WHERE option_id = %d ORDER BY optionitem_order ASC', (int) $_POST['option5'] ) );
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_products.php:3611` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3611 +3611 @@
+	// FIX: esc_html( $_POST['product_id'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<div id="ec_admin_add_new_optionitem_quantity_row"><h3>' . esc_attr__( 'Add New Quantity Item', 'wp-easycart' ) . ' <a href="admin.php?page=wp-easycart-products&subpage=products&product_id=' . esc_attr( (int) $_POST['product_id'] ) . '&ec_admin_form_action=export-option-item-quantities" target="_blank"' . wp_easycart_escape_html( apply_filters( 'wp_easycart_admin_lock_icon', ' onclick="return show_pro_required();"' ) ) . '>' . esc_attr__( 'Export', 'wp-easycart' ) . wp_easycart_escape_html( apply_filters( 'wp_easycart_admin_lock_icon', ' <span class="dashicons dashicons-lock" style="color:#FC0; margin-top:8px;"></span>' ) ) . '</a><form action="" method="POST" enctype="multipart/form-data" style="float:right; border:1px solid #CCC; padding:5px;"><input type="hidden" name="ec_admin_form_action" value="import-option-item-quantities" /><input type="hidden" name="product_id" id="product_id" value="' . esc_attr( (int) $_POST['product_id'] ) . '" /><input type="file" placeholder="' . esc_attr__( 'Choose Quantity File', 'wp-easycart' ) . '" name="import_file" /><input type="submit" value="' . esc_attr__( 'Import Quantities', 'wp-easycart' ) . '"' . wp_easycart_escape_html( apply_filters( 'wp_easycart_admin_lock_icon', ' onclick="return show_pro_required();"' ) ) . ' />' . wp_easycart_escape_html( apply_filters( 'wp_easycart_admin_lock_icon', ' <span class="dashicons dashicons-lock" style="float:right; color:#FC0; margin-top:8px;"></span>' ) ) . '</form></h3>';
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3710` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3710 +3710 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $possible_match )   /* never interpolate raw */
 		$possible_match = $wpdb->get_row( $wpdb->prepare( 'SELECT ec_product.model_number FROM ec_product WHERE ec_product.model_number = %s AND ec_product.product_id != %d', sanitize_text_field( wp_unslash( $_POST['model_number'] ) ), (int) $_POST['product_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3827` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3827 +3827 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 	$wpdb->query( $wpdb->prepare( 'UPDATE ec_product SET use_optionitem_images = 0 WHERE product_id = %d', $_POST['product_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3828` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3828 +3828 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $product )   /* never interpolate raw */
 	$product = $wpdb->get_row( $wpdb->prepare( 'SELECT model_number FROM ec_product WHERE product_id = %d', (int) $_POST['product_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3841` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3841 +3841 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 	$wpdb->query( $wpdb->prepare( 'UPDATE ec_product SET use_advanced_options = 0 WHERE product_id = %d', $_POST['product_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_products.php:3842` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_products.php
+++ b/admin/inc/wp_easycart_admin_products.php
@@ -3842 +3842 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $product )   /* never interpolate raw */
 	$product = $wpdb->get_row( $wpdb->prepare( 'SELECT model_number FROM ec_product WHERE product_id = %d', (int) $_POST['product_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_reviews.php:182` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_reviews.php
+++ b/admin/inc/wp_easycart_admin_reviews.php
@@ -182 +182 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( "UPDATE ec_review SET review_id = %s, product_id = %s, user_id = %s, approved = %s, rating = %s , title = %s , description = %s , date_submitted = %s, reviewer_name = %s  WHERE review_id = %s", $review_id, $product_id, $user_id, $approved, $rating, $title, $description, $date_submitted, $reviewer_name, $review_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -44 +44 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 			$this->edit_zone = $wpdb->get_row( $wpdb->prepare( 'SELECT ec_zone.* FROM ec_zone WHERE zone_id = %d', (int) $_GET['zone_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -47 +47 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 			$this->edit_zone = $wpdb->get_row( $wpdb->prepare( 'SELECT ec_zone_to_location.* FROM ec_zone_to_location WHERE zone_to_location = %d', (int) $_GET['zone_to_location_id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -123 +123 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( 'UPDATE ec_setting SET shipping_method = %s', sanitize_text_field( wp_unslash( $_POST['ec_option_shipping_method'] ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -334 +334 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( 'UPDATE ec_country SET ship_to_active = %d WHERE id_cnt = %d', $ship_to_active, $id_cnt ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:335` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -335 +335 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( 'UPDATE ec_state SET ship_to_active = %d WHERE idcnt_sta = %d', $ship_to_active, $id_cnt ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:343` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -343 +343 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( 'UPDATE ec_state SET ship_to_active = %d WHERE id_sta = %d', $ship_to_active, $id_sta ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:349` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -349 +349 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_zone( zone_name ) VALUES( %s )', sanitize_text_field( wp_unslash( $_POST['zone_name'] ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:358` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -358 +358 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( 'UPDATE ec_zone SET zone_name = %s WHERE zone_id = %d', sanitize_text_field( wp_unslash( $_POST['zone_name'] ) ), (int) $_POST['id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:381` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -381 +381 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $state_code )   /* never interpolate raw */
 		$state_code = $wpdb->get_var( $wpdb->prepare( 'SELECT ec_state.code_sta FROM ec_state WHERE id_sta = %d', (int) $_POST['id_sta'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -382 +382 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_zone_to_location( zone_id, iso2_cnt, code_sta ) VALUES( %s, %s, %s )', (int) $_POST['zone_id'], sanitize_text_field( wp_unslash( $_POST['iso2_cnt'] ) ), $state_code ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:391` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -391 +391 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $state_code )   /* never interpolate raw */
 		$state_code = $wpdb->get_var( $wpdb->prepare( 'SELECT ec_state.code_sta FROM ec_state WHERE id_sta = %d', (int) $_POST['id_sta'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:392` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -392 +392 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( 'UPDATE ec_zone_to_location SET zone_id = %d, iso2_cnt = %s, code_sta = %s WHERE zone_to_location_id = %d', (int) $_POST['zone_id'], sanitize_text_field( wp_unslash( $_POST['iso2_cnt'] ) ), $state_code, (int) $_POST['id'] ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:418` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -418 +418 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( 'UPDATE ec_setting SET shipping_handling_rate = %s', wp_easycart_admin_verification()->filter_float( sanitize_text_field( wp_unslash( $_POST['val'] ) ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_shipping.php:421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -421 +421 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( 'UPDATE ec_setting SET shipping_expedite_rate = %s', wp_easycart_admin_verification()->filter_float( sanitize_text_field( wp_unslash( $_POST['val'] ) ) ) ) );
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_shipping.php:782` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_shipping.php
+++ b/admin/inc/wp_easycart_admin_shipping.php
@@ -782 +782 @@
+	// FIX: esc_html( $_POST['id'] )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_attr( (int) $_POST['id'] );
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:279` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -279 +279 @@
+				// FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<a onclick="ec_admin_importer_open_close(\'' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_importer\');" class="ec_page_title_button">' . esc_attr( $this->importer_button ) . '</a>';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:280` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -280 +280 @@
+				// FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_importer" class="ec_importer_form">';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -281 +281 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<a href="' . esc_url_raw( wp_easycart_admin()->helpsystem->print_docs_url( $this->docs_guide, $this->docs_link, 'importer' ) ) . '" target="_blank" class="ec_admin_importer_help_link">' . esc_attr__( 'Need Help?', 'wp-easycart' ) . '</a> <input type="hidden" name="' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_import_file" id="' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_import_file"  class="wpec-admin-upload-input" />';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:282` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -282 +282 @@
+				// FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="button" class="ec_page_title_button" value="' . esc_attr__( 'Browse', 'wp-easycart' ) . '" id="' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_browse_button" onclick="ec_admin_import_file_upload( \'' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_import_file\', \'' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_import_button\', \'' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_importer_status\', \'' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_browse_button\', \'' . esc_attr__( 'Browse', 'wp-easycart' ) . '\');" />';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:283` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -283 +283 @@
+				// FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="button" class="ec_page_title_button ec_import_button" value="' . esc_attr__( 'Import File', 'wp-easycart' ) . '" id="' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_import_button" onclick="ec_admin_start_importer( \'' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_import_file\', \'' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_importer_status\', \'' . esc_attr( wp_create_nonce( 'wp-easycart-start-import' ) ) . '\' );" />';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -285 +285 @@
+				// FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<div id="' . esc_attr( ( ( isset( $_GET['subpage'] ) ) ? sanitize_key( $_GET['subpage'] ) : 'products' ) ) . '_importer_status" class="ec_importer_status">';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -292 +292 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="page" value="' . esc_attr( sanitize_key( $_GET['page'] ) ) . '" />';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:294` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -294 +294 @@
+				// FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="subpage" value="' . esc_attr( sanitize_key( $_GET['subpage'] ) ) . '" />';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -299 +299 @@
+						// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="hidden" name="' . esc_attr( $this->get_vars[$i] ) . '" id="' . esc_attr( $this->get_vars[$i] ) . '" value="' . esc_attr( sanitize_text_field( wp_unslash( $_GET[ $this->get_vars[ $i ] ] ) ) ) . '" />';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -382 +382 @@
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="text" name="filter_' . esc_attr( $i ) . '" style="max-width:200px;" value="' . ( ( isset( $_GET[ 'filter_' . $i ] ) ) ? esc_attr( sanitize_text_field( wp_unslash( $_GET[ 'filter_' . $i ] ) ) ) : '' ) . '" placeholder="' . esc_attr( $this->filters[ $i ]['label'] ) . '" />';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table.php:488` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table.php
+++ b/admin/inc/wp_easycart_admin_table.php
@@ -488 +488 @@
+				// FIX: esc_html( $_GET['s'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo esc_attr( sanitize_text_field( wp_unslash( $_GET['s'] ) ) );
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table_v2.php:777` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table_v2.php
+++ b/admin/inc/wp_easycart_admin_table_v2.php
@@ -777 +777 @@
+			// FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="page" value="' . esc_attr( sanitize_key( $_GET['page'] ) ) . '" />';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table_v2.php:779` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table_v2.php
+++ b/admin/inc/wp_easycart_admin_table_v2.php
@@ -779 +779 @@
+				// FIX: esc_html( $_GET['subpage'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="subpage" value="' . esc_attr( sanitize_key( $_GET['subpage'] ) ) . '" />';
```

### ⚫ XSS — `admin/inc/wp_easycart_admin_table_v2.php:784` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_table_v2.php
+++ b/admin/inc/wp_easycart_admin_table_v2.php
@@ -784 +784 @@
+						// FIX: esc_html( $var )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<input type="hidden" name="' . esc_attr( $var ) . '" id="' . esc_attr( $var ) . '" value="' . esc_attr( sanitize_text_field( wp_unslash( $_GET[ $var ] ) ) ) . '" />';
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_taxes.php:184` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_taxes.php
+++ b/admin/inc/wp_easycart_admin_taxes.php
@@ -184 +184 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_taxrate( tax_by_all, all_rate ) VALUES( 1, %s )', wp_easycart_admin_verification()->filter_float( sanitize_text_field( wp_unslash( $_POST['ec_global_tax_rate'] ) ) ) ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_taxes.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_taxes.php
+++ b/admin/inc/wp_easycart_admin_taxes.php
@@ -242 +242 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 						$wpdb->query( $wpdb->prepare( 'UPDATE ec_taxrate SET tax_by_vat = %d, tax_by_single_vat = %d WHERE taxrate_id = %d', $tax_by_vat, $tax_by_single_vat, (int) $vat_tax_row->taxrate_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_taxes.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_taxes.php
+++ b/admin/inc/wp_easycart_admin_taxes.php
@@ -245 +245 @@
+						// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 						$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_taxrate( tax_by_vat, tax_by_single_vat ) VALUES( %d, %d )', $tax_by_vat, $tax_by_single_vat ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_taxes.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_taxes.php
+++ b/admin/inc/wp_easycart_admin_taxes.php
@@ -260 +260 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_taxrate SET vat_rate = %s WHERE taxrate_id = %d', sanitize_text_field( wp_unslash( $_POST['val'] ) ), (int) $vat_tax_row->taxrate_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_user_role.php:121` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_user_role.php
+++ b/admin/inc/wp_easycart_admin_user_role.php
@@ -121 +121 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_role( role_label, admin_access ) VALUES( %s, %d )', $role_label, $admin_access ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_user_role.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_user_role.php
+++ b/admin/inc/wp_easycart_admin_user_role.php
@@ -155 +155 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_role SET role_label = %s, admin_access = %d WHERE role_id = %d', $role_label, $admin_access, $role_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_users.php:213` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_users.php
+++ b/admin/inc/wp_easycart_admin_users.php
@@ -213 +213 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_user( email, password, first_name, last_name, user_level, is_subscriber, exclude_tax, exclude_shipping, allow_shipping_bypass, is_stripe_test_user, user_notes, vat_registration_number, email_other ) VALUES( %s, %s, %s, %s, %s, %d, %d, %d, %d, %d, %s, %s, %s )', $email, $password, $first_name, $last_name, $user_level, $is_subscriber, $exclude_tax, $exclude_shipping, $allow_shipping_bypass, $is_stripe_test_user, $user_notes, $vat_registration_number, $email_other ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_users.php:334` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_users.php
+++ b/admin/inc/wp_easycart_admin_users.php
@@ -334 +334 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_user SET email = %s, first_name = %s, last_name = %s, user_level = %s, is_subscriber = %d, exclude_tax = %d, exclude_shipping = %d, allow_shipping_bypass = %d, is_stripe_test_user = %d, user_notes = %s, vat_registration_number = %s, email_other = %s WHERE ec_user.user_id = %d', $email, $first_name, $last_name, $user_level, $is_subscriber, $exclude_tax, $exclude_shipping, $allow_shipping_bypass, $is_stripe_test_user, $user_notes, $vat_registration_number, $email_other, $user_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_users.php:337` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_users.php
+++ b/admin/inc/wp_easycart_admin_users.php
@@ -337 +337 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( 'UPDATE ec_user SET email = %s, password = %s, first_name = %s, last_name = %s, user_level = %s, is_subscriber = %d, exclude_tax = %d, exclude_shipping = %d, allow_shipping_bypass = %d, is_stripe_test_user = %d, user_notes = %s, vat_registration_number = %s, email_other = %s WHERE user_id = %d', $email, md5( $password ), $first_name, $last_name, $user_level, $is_subscriber, $exclude_tax, $exclude_shipping, $allow_shipping_bypass, $is_stripe_test_user, $user_notes, $vat_registration_number, $email_other, $user_id ) );
```

### ⚫ SQLI — `admin/inc/wp_easycart_admin_users.php:444` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/inc/wp_easycart_admin_users.php
+++ b/admin/inc/wp_easycart_admin_users.php
@@ -444 +444 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare( 'UPDATE ec_user SET password = %s WHERE user_id = %d', $password, (int) $bulk_id ) );
```

### ⚫ XSS — `admin/template/orders/orders/order-history.php:16` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/orders/orders/order-history.php
+++ b/admin/template/orders/orders/order-history.php
@@ -16 +16 @@
+													// FIX: esc_html( $_GET['order_id'] )   /* or esc_attr / wp_kses_post depending on context */
 													<a href="#"><?php echo sprintf( esc_attr__( 'Order %d was created!', 'wp-easycart' ), ( ( isset( $_GET['order_id'] ) ) ? (int) $_GET['order_id'] : '' ) ); ?></a>
```

### ⚫ XSS — `admin/template/orders/orders/order-history.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/orders/orders/order-history.php
+++ b/admin/template/orders/orders/order-history.php
@@ -44 +44 @@
+													// FIX: esc_html( $_GET['order_id'] )   /* or esc_attr / wp_kses_post depending on context */
 													<a href="#"><?php echo sprintf( esc_attr__( 'Order logging is limited', 'wp-easycart' ), ( ( isset( $_GET['order_id'] ) ) ? (int) $_GET['order_id'] : '' ) ); ?></a>
```

### ⚫ XSS — `admin/template/products/categories/category-details.php:23` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/products/categories/category-details.php
+++ b/admin/template/products/categories/category-details.php
@@ -23 +23 @@
+                        // FIX: esc_html( $_GET['category_id'] )   /* or esc_attr / wp_kses_post depending on context */
                         <?php if( isset( $_GET['category_id'] ) ){ ?><a href="<?php echo esc_url_raw( $this->get_category_link( ) ); ?>" class="ec_page_title_button"><?php esc_attr_e( 'View on Site', 'wp-easycart' ); ?></a><?php }?>
```

### ⚫ XSS — `admin/template/products/categories/category-details.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/products/categories/category-details.php
+++ b/admin/template/products/categories/category-details.php
@@ -39 +39 @@
+                // FIX: esc_html( $_GET['category_id'] )   /* or esc_attr / wp_kses_post depending on context */
                 <?php if( isset( $_GET['category_id'] ) ){ ?><a href="<?php echo esc_url_raw( $this->get_category_link( ) ); ?>" class="ec_page_title_button"><?php esc_attr_e( 'View on Site', 'wp-easycart' ); ?></a><?php }?>
```

### ⚫ SQLI — `admin/template/products/categories/product-list.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/products/categories/product-list.php
+++ b/admin/template/products/categories/product-list.php
@@ -7 +7 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $category_name )   /* never interpolate raw */
 $category_name = $wpdb->get_var( $wpdb->prepare( "SELECT ec_category.category_name FROM ec_category WHERE ec_category.category_id = %d", (int) $_GET['category_id'] ) );
```

### ⚫ SQLI — `admin/template/products/menus/menulevel2-details.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/products/menus/menulevel2-details.php
+++ b/admin/template/products/menus/menulevel2-details.php
@@ -9 +9 @@
-		$menulevel1_id = $wpdb->get_var( $wpdb->prepare( "SELECT ec_menulevel2.menulevel1_id FROM ec_menulevel2 WHERE ec_menulevel2.menulevel2_id = %d", (int) $_GET['menulevel2_id'] ) );	
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $menulevel1_id )   /* never interpolate raw */
+		$menulevel1_id = $wpdb->get_var( $wpdb->prepare( "SELECT ec_menulevel2.menulevel1_id FROM ec_menulevel2 WHERE ec_menulevel2.menulevel2_id = %d", (int) $_GET['menulevel2_id'] ) );
```

### ⚫ SQLI — `admin/template/products/menus/menulevel3-details.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/products/menus/menulevel3-details.php
+++ b/admin/template/products/menus/menulevel3-details.php
@@ -9 +9 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $menulevel2_id )   /* never interpolate raw */
 		$menulevel2_id = $wpdb->get_var( $wpdb->prepare( "SELECT ec_menulevel3.menulevel2_id FROM ec_menulevel3 WHERE ec_menulevel3.menulevel3_id = %d", (int) $_GET['menulevel3_id'] ) );
```

### ⚫ SQLI — `admin/template/products/menus/submenu-list.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/products/menus/submenu-list.php
+++ b/admin/template/products/menus/submenu-list.php
@@ -7 +7 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $menu_name )   /* never interpolate raw */
 $menu_name = $wpdb->get_var( $wpdb->prepare("SELECT ec_menulevel1.name FROM ec_menulevel1 WHERE ec_menulevel1.menulevel1_id = %d", (int) $_GET['menulevel1_id'] ) );
```

### ⚫ SQLI — `admin/template/products/menus/subsubmenu-list.php:7` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/products/menus/subsubmenu-list.php
+++ b/admin/template/products/menus/subsubmenu-list.php
@@ -7 +7 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $menu_name )   /* never interpolate raw */
 $menu_name = $wpdb->get_var( $wpdb->prepare("SELECT ec_menulevel2.name FROM ec_menulevel2 WHERE ec_menulevel2.menulevel2_id = %d", (int) $_GET['menulevel2_id'] ) );
```

### ⚫ SQLI — `admin/template/products/menus/subsubmenu-list.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/products/menus/subsubmenu-list.php
+++ b/admin/template/products/menus/subsubmenu-list.php
@@ -8 +8 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $menu1_id )   /* never interpolate raw */
 $menu1_id = $wpdb->get_var( $wpdb->prepare("SELECT ec_menulevel2.menulevel1_id FROM ec_menulevel2 WHERE ec_menulevel2.menulevel2_id = %d", (int) $_GET['menulevel2_id'] ) );
```

### ⚫ SQLI — `admin/template/products/options/optionitem-details.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/products/options/optionitem-details.php
+++ b/admin/template/products/options/optionitem-details.php
@@ -9 +9 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $option_id )   /* never interpolate raw */
             $option_id = $wpdb->get_var( $wpdb->prepare( "SELECT ec_optionitem.option_id FROM ec_optionitem WHERE ec_optionitem.optionitem_id = %d", (int) $_GET['optionitem_id'] ) );
```

### ⚫ SQLI — `admin/template/products/options/optionitem-list.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/products/options/optionitem-list.php
+++ b/admin/template/products/options/optionitem-list.php
@@ -8 +8 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $option_data )   /* never interpolate raw */
 $option_data = $wpdb->get_results( $wpdb->prepare( 'SELECT ec_option.option_name, ec_option.option_type FROM ec_option WHERE ec_option.option_id = %d', (int) $_GET['option_id'] ) );
```

### ⚫ XSS — `admin/template/users/users/user-details.php:13` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/template/users/users/user-details.php
+++ b/admin/template/users/users/user-details.php
@@ -13 +13 @@
+						// FIX: esc_html( $_GET['ec_admin_form_action'] )   /* or esc_attr / wp_kses_post depending on context */
 						<span><?php if( isset( $_GET['ec_admin_form_action'] ) && $_GET['ec_admin_form_action'] == 'add-new' ){ esc_attr_e( 'ADD NEW USER ACCOUNT', 'wp-easycart' ); }else{ esc_attr_e( 'EDIT USER ACCOUNT', 'wp-easycart' ); echo esc_attr( ' - ' . $this->user->first_name . ' ' . $this->user->last_name . ' (' . $this->user->user_id . ')' ); } ?></span>
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -139 +139 @@
-						<li class="ec_details_swatch <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionsets[$i]->optionset[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php 
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
+						<li class="ec_details_swatch <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionsets[$i]->optionset[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -157 +157 @@
-						<li class="ec_details_swatch wpeasycart-html-swatch <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>" title="<?php 
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
+						<li class="ec_details_swatch wpeasycart-html-swatch <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>" title="<?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:202` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -202 +202 @@
-					<option value="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"<?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> selected="selected"<?php }?>><?php echo wp_easycart_escape_html( $optionsets[$i]->optionset[$j]->optionitem_name ); ?> <?php 
+					// FIX: esc_html( $optionsets[$i] )   /* or esc_attr / wp_kses_post depending on context */
+					<option value="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"<?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> selected="selected"<?php }?>><?php echo wp_easycart_escape_html( $optionsets[$i]->optionset[$j]->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -273 +273 @@
-							<div class="ec_details_checkbox_row"><input type="checkbox" class="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $optionitem->optionitem_id ); ?>" value="<?php echo esc_html( wp_easycart_escape_html( $optionitem->optionitem_name ) ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> checked="checked"<?php }?> /> <?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php 
+							// FIX: esc_html( $optionset )   /* or esc_attr / wp_kses_post depending on context */
+							<div class="ec_details_checkbox_row"><input type="checkbox" class="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $optionitem->optionitem_id ); ?>" value="<?php echo esc_html( wp_easycart_escape_html( $optionitem->optionitem_name ) ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> checked="checked"<?php }?> /> <?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:305` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -305 +305 @@
+							// FIX: esc_html( $optionitem )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> selected="selected"<?php }?>><?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:333` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -333 +333 @@
+						// FIX: esc_html( $_GET['o'.$optionset->option_id] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" value="<?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); } ?>" class="ec_is_datepicker" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" /><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:385` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -385 +385 @@
-								<li class="ec_details_swatch ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionitems[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionitems[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionitems[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionitems[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?> <?php 
+								// FIX: esc_html( $first_optionitem_image_type )   /* or esc_attr / wp_kses_post depending on context */
+								<li class="ec_details_swatch ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionitems[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionitems[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionitems[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionitems[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:403` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -403 +403 @@
-									<li class="ec_details_swatch wpeasycart-html-swatch ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?><?php 
+									// FIX: esc_html( $first_optionitem_image_type )   /* or esc_attr / wp_kses_post depending on context */
+									<li class="ec_details_swatch wpeasycart-html-swatch ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:480` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -480 +480 @@
+							// FIX: esc_html( $first_optionitem_image_type )   /* or esc_attr / wp_kses_post depending on context */
 							<div class="ec_details_radio_row <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?>"><input type="radio" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" value="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> checked="checked"<?php }?> /> <?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:507` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -507 +507 @@
+						// FIX: esc_html( $_GET['o'.$optionset->option_id] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" value="<?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); }else if( $optionitems[0]->optionitem_initial_value != '' ){ echo esc_attr( $optionitems[0]->optionitem_initial_value ); } ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>"<?php if( isset( $optionset->option_meta['min_length'] ) && '' != $optionset->option_meta['min_length'] ) { ?> minlength="<?php echo esc_attr( $optionset->option_meta['min_length'] ); ?>"<?php }?><?php if( isset( $optionset->option_meta['max_length'] ) && '' != $optionset->option_meta['max_length'] ) { ?> maxlength="<?php echo esc_attr( $optionset->option_meta['max_length'] ); ?>"<?php }?> data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" data-optionitem-price-per-character="<?php echo esc_attr( $optionitems[0]->optionitem_price_per_character ); ?>" /><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:530` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -530 +530 @@
+						// FIX: esc_html( $_GET['o'.$optionset->option_id] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="number" value="<?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); }else if( $optionitems[0]->optionitem_initial_value != '' ){ echo esc_attr( $optionitems[0]->optionitem_initial_value ); } ?>" min="<?php echo esc_attr( $optionset->option_meta['min'] ); ?>" max="<?php echo esc_attr( $optionset->option_meta['max'] ); ?>" step="<?php echo esc_attr( $optionset->option_meta['step'] ); ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" /><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php:553` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
+++ b/design/layout/base-responsive-v3/ec_add_to_cart_shortcode.php
@@ -553 +553 @@
+						// FIX: esc_html( $optionset )   /* or esc_attr / wp_kses_post depending on context */
 						<textarea name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" data-optionitem-price-per-character="<?php echo esc_attr( $optionitems[0]->optionitem_price_per_character ); ?>"><?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); } ?></textarea><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_breadcrumb_widget.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_breadcrumb_widget.php
+++ b/design/layout/base-responsive-v3/ec_breadcrumb_widget.php
@@ -98 +98 @@
+				// FIX: esc_html( $divider )   /* or esc_attr / wp_kses_post depending on context */
 				echo "<span class=\"raquo\">" . esc_attr( $divider ) . "</span>" . '<a href="' . esc_attr( $store_page . $permalink_divider ) . 'ec_search=' . esc_attr( sanitize_text_field( $_GET['ec_search'] ) ) . '">' . esc_attr( sanitize_text_field( $_GET['ec_search'] ) ) . '</a>';
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_cart_invoice.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_cart_invoice.php
+++ b/design/layout/base-responsive-v3/ec_cart_invoice.php
@@ -126 +126 @@
+			// FIX: esc_html( $_GET['source'] )   /* or esc_attr / wp_kses_post depending on context */
 			source: '<?php echo esc_attr( sanitize_text_field( $_GET['source'] ) ); ?>',
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_cart_invoice.php:127` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_cart_invoice.php
+++ b/design/layout/base-responsive-v3/ec_cart_invoice.php
@@ -127 +127 @@
+			// FIX: esc_html( $_GET['client_secret'] )   /* or esc_attr / wp_kses_post depending on context */
 			client_secret: '<?php echo esc_attr( sanitize_text_field( $_GET['client_secret'] ) ); ?>',
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_cart_paypal_express.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_cart_paypal_express.php
+++ b/design/layout/base-responsive-v3/ec_cart_paypal_express.php
@@ -18 +18 @@
+	// FIX: esc_html( $_GET['OID'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="paypal_order_id" value="<?php echo esc_attr( ( isset( $_GET['OID'] ) ) ? strtoupper( preg_replace( "/[^A-Za-z0-9\-]/", '', sanitize_text_field( $_GET['OID'] ) ) ) : strtoupper( preg_replace( "/[^A-Za-z0-9\-]/", '', $oid ) ) ); ?>" />
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_cart_paypal_express.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_cart_paypal_express.php
+++ b/design/layout/base-responsive-v3/ec_cart_paypal_express.php
@@ -20 +20 @@
+	// FIX: esc_html( $_GET['PID'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="paypal_payment_id" value="<?php echo esc_attr( ( isset( $_GET['PID'] ) ) ? strtoupper( preg_replace( "/[^A-Za-z0-9\-]/", '', sanitize_text_field( $_GET['PID'] ) ) ) : strtoupper( preg_replace( "/[^A-Za-z0-9\-]/", '', $pid ) ) ); ?>" />
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_cart_paypal_express.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_cart_paypal_express.php
+++ b/design/layout/base-responsive-v3/ec_cart_paypal_express.php
@@ -22 +22 @@
+	// FIX: esc_html( $_GET['PYID'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" name="paypal_payer_id" value="<?php echo esc_attr( ( isset( $_GET['PYID'] ) ) ? strtoupper( preg_replace( "/[^A-Za-z0-9\-]/", '', sanitize_text_field( $_GET['PYID'] ) ) ) : strtoupper( preg_replace( "/[^A-Za-z0-9]/", '', $pyid ) ) ); ?>" />
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_manufacturer_widget.php:4` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_manufacturer_widget.php
+++ b/design/layout/base-responsive-v3/ec_manufacturer_widget.php
@@ -4 +4 @@
+	  // FIX: esc_html( $filter )   /* or esc_attr / wp_kses_post depending on context */
 	  <div><a href="<?php echo esc_attr( $filter->get_link_string( 3 ) ) . "&amp;manufacturer=" . esc_attr( $manufacturers[$i]->manufacturer_id ); ?>" class="menu_link"><?php if( isset( $_GET['manufacturer'] ) && $_GET['manufacturer'] == $manufacturers[$i]->manufacturer_id ){ echo "<b>"; } ?><?php echo esc_attr( $manufacturers[$i]->name ); ?> (<?php echo esc_attr( $manufacturers[$i]->product_count ); ?>)<?php if( isset( $_GET['manufacturer'] ) && $_GET['manufacturer'] == $manufacturers[$i]->manufacturer_id ){ echo "</b>"; } ?></a>
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_pricepoint_widget.php:6` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_pricepoint_widget.php
+++ b/design/layout/base-responsive-v3/ec_pricepoint_widget.php
@@ -6 +6 @@
+                	// FIX: esc_html( $filter )   /* or esc_attr / wp_kses_post depending on context */
                 	<a href="<?php echo esc_attr( $filter->get_link_string( 4 ) ) . "&amp;pricepoint=" . esc_attr( $pricepoints[$i]->pricepoint_id ); ?>" class="menu_link"><?php if( isset( $_GET['pricepoint'] ) && $_GET['pricepoint'] == $pricepoints[$i]->pricepoint_id ){ echo "<b>"; } ?><?php echo wp_easycart_language( )->get_text( 'ec_pricepoint_widget', 'less_than' )?> <?php echo esc_attr( $GLOBALS['currency']->get_currency_display( $pricepoints[$i]->high_point ) ); ?> (<?php echo esc_attr( $pricepoints[$i]->product_count_below ); ?>)<?php if( isset( $_GET['pricepoint'] ) && $_GET['pricepoint'] == $pricepoints[$i]->pricepoint_id ){ echo "</b>"; } ?></a>
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_pricepoint_widget.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_pricepoint_widget.php
+++ b/design/layout/base-responsive-v3/ec_pricepoint_widget.php
@@ -15 +15 @@
+                	// FIX: esc_html( $filter )   /* or esc_attr / wp_kses_post depending on context */
                 	<a href="<?php echo esc_attr( $filter->get_link_string( 4 ) ) . "&amp;pricepoint=" . esc_attr( $pricepoints[$i]->pricepoint_id ); ?>" class="menu_link"><?php if( isset( $_GET['pricepoint'] ) && $_GET['pricepoint'] == $pricepoints[$i]->pricepoint_id ){ echo "<b>"; } ?><?php echo wp_easycart_language( )->get_text( 'ec_pricepoint_widget', 'greater_than' )?> <?php echo esc_attr( $GLOBALS['currency']->get_currency_display( $pricepoints[$i]->low_point ) ); ?> (<?php echo esc_attr( $pricepoints[$i]->product_count_above ); ?>)<?php if( isset( $_GET['pricepoint'] ) && $_GET['pricepoint'] == $pricepoints[$i]->pricepoint_id ){ echo "</b>"; } ?></a>
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_pricepoint_widget.php:24` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_pricepoint_widget.php
+++ b/design/layout/base-responsive-v3/ec_pricepoint_widget.php
@@ -24 +24 @@
+                	// FIX: esc_html( $filter )   /* or esc_attr / wp_kses_post depending on context */
                 	<a href="<?php echo esc_attr( $filter->get_link_string( 4 ) ) . "&amp;pricepoint=" . esc_attr( $pricepoints[$i]->pricepoint_id ); ?>" class="menu_link"><?php if( isset( $_GET['pricepoint'] ) && $_GET['pricepoint'] == $pricepoints[$i]->pricepoint_id ){ echo "<b>"; } ?><?php echo esc_attr( $GLOBALS['currency']->get_currency_display( $pricepoints[$i]->low_point ) ); ?> - <?php echo esc_attr( $GLOBALS['currency']->get_currency_display( $pricepoints[$i]->high_point ) ); ?> (<?php echo esc_attr( $pricepoints[$i]->product_count_between ); ?>)<?php if( isset( $_GET['pricepoint'] ) && $_GET['pricepoint'] == $pricepoints[$i]->pricepoint_id ){ echo "</b>"; } ?></a>
```

### ⚫ SQLI — `design/layout/base-responsive-v3/ec_product_details_page.php:419` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -419 +419 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 	$wpdb->query( $wpdb->prepare( "UPDATE ec_product_subscriber SET status = 'unsubscribed' WHERE email = %s AND product_subscriber_id = %d", sanitize_email( $_GET['unsubscribe_email'] ), (int) $_GET['unsubscribe_id'] ) );
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:1708` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -1708 +1708 @@
-						<li class="ec_details_swatch <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $this->product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $this->product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionsets[$i]->optionset[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php 
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
+						<li class="ec_details_swatch <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $this->product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $this->product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionsets[$i]->optionset[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:1726` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -1726 +1726 @@
-						<li class="ec_details_swatch wpeasycart-html-swatch <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $this->product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $this->product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>" title="<?php 
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
+						<li class="ec_details_swatch wpeasycart-html-swatch <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $this->product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $this->product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>" title="<?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:1771` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -1771 +1771 @@
-					<option value="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $this->product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $this->product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"<?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> selected="selected"<?php }?>><?php echo wp_easycart_escape_html( $optionsets[$i]->optionset[$j]->optionitem_name ); ?> <?php 
+					// FIX: esc_html( $optionsets[$i] )   /* or esc_attr / wp_kses_post depending on context */
+					<option value="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $this->product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $this->product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"<?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> selected="selected"<?php }?>><?php echo wp_easycart_escape_html( $optionsets[$i]->optionset[$j]->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:1843` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -1843 +1843 @@
-							<div class="ec_details_checkbox_row"><input type="checkbox" class="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $optionitem->optionitem_id ); ?>" value="<?php echo esc_html( wp_easycart_escape_html( $optionitem->optionitem_name ) ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> checked="checked"<?php }?> /> <?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php 
+							// FIX: esc_html( $optionset )   /* or esc_attr / wp_kses_post depending on context */
+							<div class="ec_details_checkbox_row"><input type="checkbox" class="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $optionitem->optionitem_id ); ?>" value="<?php echo esc_html( wp_easycart_escape_html( $optionitem->optionitem_name ) ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> checked="checked"<?php }?> /> <?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:1875` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -1875 +1875 @@
+							// FIX: esc_html( $optionitem )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> selected="selected"<?php }?>><?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:1903` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -1903 +1903 @@
+						// FIX: esc_html( $_GET['o'.$optionset->option_id] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" value="<?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); } ?>" class="ec_is_datepicker" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" /><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:1955` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -1955 +1955 @@
-								<li class="ec_details_swatch ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionitems[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionitems[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionitems[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionitems[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?> <?php 
+								// FIX: esc_html( $first_optionitem_image_type )   /* or esc_attr / wp_kses_post depending on context */
+								<li class="ec_details_swatch ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionitems[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionitems[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionitems[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionitems[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:1973` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -1973 +1973 @@
-									<li class="ec_details_swatch wpeasycart-html-swatch ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?><?php 
+									// FIX: esc_html( $first_optionitem_image_type )   /* or esc_attr / wp_kses_post depending on context */
+									<li class="ec_details_swatch wpeasycart-html-swatch ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:2050` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -2050 +2050 @@
+							// FIX: esc_html( $first_optionitem_image_type )   /* or esc_attr / wp_kses_post depending on context */
 							<div class="ec_details_radio_row <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?>"><input type="radio" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" value="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> checked="checked"<?php }?> /> <?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:2077` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -2077 +2077 @@
+						// FIX: esc_html( $_GET['o'.$optionset->option_id] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" value="<?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); }else if( $optionitems[0]->optionitem_initial_value != '' ){ echo esc_attr( $optionitems[0]->optionitem_initial_value ); } ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>"<?php if( isset( $optionset->option_meta['min_length'] ) && '' != $optionset->option_meta['min_length'] ) { ?> minlength="<?php echo esc_attr( $optionset->option_meta['min_length'] ); ?>"<?php }?><?php if( isset( $optionset->option_meta['max_length'] ) && '' != $optionset->option_meta['max_length'] ) { ?> maxlength="<?php echo esc_attr( $optionset->option_meta['max_length'] ); ?>"<?php }?> data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" data-optionitem-price-per-character="<?php echo esc_attr( $optionitems[0]->optionitem_price_per_character ); ?>" /><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:2100` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -2100 +2100 @@
+						// FIX: esc_html( $_GET['o'.$optionset->option_id] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="number" value="<?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); }else if( $optionitems[0]->optionitem_initial_value != '' ){ echo esc_attr( $optionitems[0]->optionitem_initial_value ); } ?>" min="<?php echo esc_attr( $optionset->option_meta['min'] ); ?>" max="<?php echo esc_attr( $optionset->option_meta['max'] ); ?>" step="<?php echo esc_attr( $optionset->option_meta['step'] ); ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" /><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page.php:2123` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page.php
@@ -2123 +2123 @@
+						// FIX: esc_html( $optionset )   /* or esc_attr / wp_kses_post depending on context */
 						<textarea name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $this->product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $this->product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" data-optionitem-price-per-character="<?php echo esc_attr( $optionitems[0]->optionitem_price_per_character ); ?>"><?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); } ?></textarea><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:146` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -146 +146 @@
-						<li class="ec_details_swatch_ele <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionsets[$i]->optionset[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php 
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
+						<li class="ec_details_swatch_ele <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionsets[$i]->optionset[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionsets[$i]->optionset[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -164 +164 @@
-						<li class="ec_details_swatch_ele wpeasycart-html-swatch-ele <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>" title="<?php 
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
+						<li class="ec_details_swatch_ele wpeasycart-html-swatch-ele <?php echo ( 0 == $i ) ? 'ec_optionitem_images' : ''; ?> ec_option<?php echo esc_attr( $i+1 ); ?> ec_option<?php echo esc_attr( $i+1 ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?><?php if( $optionitem_in_stock ){ ?> ec_active <?php }?><?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-optionitem-id="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ) && $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>" title="<?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:209` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -209 +209 @@
-					<option value="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"<?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> selected="selected"<?php }?>><?php echo wp_easycart_escape_html( $optionsets[$i]->optionset[$j]->optionitem_name ); ?> <?php 
+					// FIX: esc_html( $optionsets[$i] )   /* or esc_attr / wp_kses_post depending on context */
+					<option value="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_id ); ?>"<?php if( $product->use_optionitem_quantity_tracking && $i == 0 ){ ?> data-optionitem-quantity="<?php echo esc_attr( $product->option1quantity[$optionsets[$i]->optionset[$j]->optionitem_id] ); ?>"<?php }?> data-optionitem-price="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price ); }else{ echo "0.00"; } ?>" data-optionitem-price-onetime="<?php if( $optionsets[$i]->optionset[$j]->optionitem_price_onetime != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_onetime ); }else{ echo "0.00"; } ?>" data-optionitem-price-override="<?php if( isset( $optionsets[$i]->optionset[$j]->optionitem_price_override ) && $optionsets[$i]->optionset[$j]->optionitem_price_override != "" ){ echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_override ); }else{ echo "-1.00"; } ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionsets[$i]->optionset[$j]->optionitem_price_multiplier ); ?>"<?php if( $optionsets[$i]->optionset[$j]->optionitem_initially_selected || ( isset( $optionsets[$i]->option_meta['url_var'] ) && $optionsets[$i]->option_meta['url_var'] != '' && isset( $_GET[$optionsets[$i]->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionsets[$i]->option_meta['url_var']] ) ) == strtolower( $optionsets[$i]->optionset[$j]->optionitem_name ) ) || ( isset( $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] ) && $_GET['o'.$optionsets[$i]->optionset[$j]->option_id] == $optionsets[$i]->optionset[$j]->optionitem_name ) ){ ?> selected="selected"<?php }?>><?php echo wp_easycart_escape_html( $optionsets[$i]->optionset[$j]->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:281` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -281 +281 @@
-								<label><input type="checkbox" class="ec_details_checkbox_ele ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $optionitem->optionitem_id ); ?>" value="<?php echo esc_html( wp_easycart_escape_html( $optionitem->optionitem_name ) ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> checked="checked"<?php }?> /> <?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php 
+								// FIX: esc_html( $optionset )   /* or esc_attr / wp_kses_post depending on context */
+								<label><input type="checkbox" class="ec_details_checkbox_ele ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $optionitem->optionitem_id ); ?>" value="<?php echo esc_html( wp_easycart_escape_html( $optionitem->optionitem_name ) ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> checked="checked"<?php }?> /> <?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:314` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -314 +314 @@
+							// FIX: esc_html( $optionitem )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> selected="selected"<?php }?>><?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:342` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -342 +342 @@
+						// FIX: esc_html( $_GET['o'.$optionset->option_id] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" value="<?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); } ?>" class="ec_is_datepicker" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" /><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -394 +394 @@
-								<li class="ec_details_swatch_ele ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionitems[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionitems[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionitems[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionitems[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?> <?php 
+								// FIX: esc_html( $first_optionitem_image_type )   /* or esc_attr / wp_kses_post depending on context */
+								<li class="ec_details_swatch_ele ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>"><img src="<?php if( substr( $optionitems[$j]->optionitem_icon, 0, 7 ) == 'http://' || substr( $optionitems[$j]->optionitem_icon, 0, 8 ) == 'https://' ){ echo esc_attr( $optionitems[$j]->optionitem_icon ); }else{ echo esc_attr( plugins_url( "/wp-easycart-data/products/swatches/" . $optionitems[$j]->optionitem_icon, EC_PLUGIN_DATA_DIRECTORY ) ); } ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:412` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -412 +412 @@
-									<li class="ec_details_swatch_ele wpeasycart-html-swatch-ele ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?><?php 
+									// FIX: esc_html( $first_optionitem_image_type )   /* or esc_attr / wp_kses_post depending on context */
+									<li class="ec_details_swatch_ele wpeasycart-html-swatch-ele ec_advanced <?php echo ( $first_optionitem_image_type ) ? 'ec_optionitem_images' : ''; ?> ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?> ec_active<?php if( $optionitems[$j]->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) == $optionitems[$j]->optionitem_name ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitems[$j]->optionitem_name ) ){ ?> ec_selected<?php }?>" data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-id="<?php echo esc_attr( $optionitems[$j]->optionitem_id ); ?>" data-option-id="<?php echo esc_attr( $optionset->option_id ); ?>" data-product-option-id="<?php echo esc_attr( $optionset->option_to_product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[$j]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[$j]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[$j]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[$j]->optionitem_price_multiplier ); ?>" title="<?php echo esc_attr( $optionitems[$j]->optionitem_name ); ?><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:490` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -490 +490 @@
+								// FIX: esc_html( $optionset )   /* or esc_attr / wp_kses_post depending on context */
 								<label><input type="radio" class="ec_details_radio_ele" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" value="<?php echo esc_attr( $optionitem->optionitem_id ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitem->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitem->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitem->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitem->optionitem_price_multiplier ); ?>"<?php if( $optionitem->optionitem_initially_selected || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) && strtolower( sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ) == strtolower( $optionitem->optionitem_name ) ) || ( isset( $_GET['o'.$optionset->option_id] ) && sanitize_text_field( $_GET['o'.$optionset->option_id] ) == $optionitem->optionitem_name ) ){ ?> checked="checked"<?php }?> data-rand-id="<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" /> <?php echo wp_easycart_escape_html( $optionitem->optionitem_name ); ?> <?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:518` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -518 +518 @@
+						// FIX: esc_html( $_GET['o'.$optionset->option_id] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="text" value="<?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); }else if( $optionitems[0]->optionitem_initial_value != '' ){ echo esc_attr( $optionitems[0]->optionitem_initial_value ); } ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>"<?php if( isset( $optionset->option_meta['min_length'] ) && '' != $optionset->option_meta['min_length'] ) { ?> minlength="<?php echo esc_attr( $optionset->option_meta['min_length'] ); ?>"<?php }?><?php if( isset( $optionset->option_meta['max_length'] ) && '' != $optionset->option_meta['max_length'] ) { ?> maxlength="<?php echo esc_attr( $optionset->option_meta['max_length'] ); ?>"<?php }?> data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" data-optionitem-price-per-character="<?php echo esc_attr( $optionitems[0]->optionitem_price_per_character ); ?>" /><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:541` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -541 +541 @@
+						// FIX: esc_html( $_GET['o'.$optionset->option_id] )   /* or esc_attr / wp_kses_post depending on context */
 						<input type="number" value="<?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); }else if( $optionitems[0]->optionitem_initial_value != '' ){ echo esc_attr( $optionitems[0]->optionitem_initial_value ); } ?>" min="<?php echo esc_attr( $optionset->option_meta['min'] ); ?>" max="<?php echo esc_attr( $optionset->option_meta['max'] ); ?>" step="<?php echo esc_attr( $optionset->option_meta['step'] ); ?>" name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" /><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php:564` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
+++ b/design/layout/base-responsive-v3/ec_product_details_page_add_to_cart.php
@@ -564 +564 @@
+						// FIX: esc_html( $optionset )   /* or esc_attr / wp_kses_post depending on context */
 						<textarea name="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>" id="ec_option_adv_<?php echo esc_attr( $optionset->option_to_product_id ); ?>_<?php echo esc_attr( $product->product_id ); ?>_<?php echo esc_attr( $wpeasycart_addtocart_shortcode_rand ); ?>" data-product-id="<?php echo esc_attr( $product->product_id ); ?>" data-optionitem-price="<?php echo esc_attr( $optionitems[0]->optionitem_price ); ?>" data-optionitem-price-onetime="<?php echo esc_attr( $optionitems[0]->optionitem_price_onetime ); ?>" data-optionitem-price-override="<?php echo esc_attr( $optionitems[0]->optionitem_price_override ); ?>" data-optionitem-price-multiplier="<?php echo esc_attr( $optionitems[0]->optionitem_price_multiplier ); ?>" data-optionitem-price-per-character="<?php echo esc_attr( $optionitems[0]->optionitem_price_per_character ); ?>"><?php if( isset( $_GET['o'.$optionset->option_id] ) || ( isset( $optionset->option_meta['url_var'] ) && $optionset->option_meta['url_var'] != '' && isset( $_GET[$optionset->option_meta['url_var']] ) ) ){ echo esc_attr( htmlspecialchars( ( ( isset( $_GET['o'.$optionset->option_id] ) ) ? sanitize_text_field( $_GET['o'.$optionset->option_id] ) : sanitize_text_field( $_GET[$optionset->option_meta['url_var']] ) ), ENT_QUOTES ) ); } ?></textarea><?php
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_page.php:577` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_page.php
+++ b/design/layout/base-responsive-v3/ec_product_page.php
@@ -577 +577 @@
+				// FIX: esc_html( $_GET['ec_search'] )   /* or esc_attr / wp_kses_post depending on context */
 				<input type="text" value="<?php echo esc_attr( ( ( isset( $_GET['ec_search'] ) ) ? preg_replace( '/[^a-zA-Z0-9\-\_\s]/', '', $_GET['ec_search'] ) : '' ) ); ?>" name="ec_search" placeholder="<?php echo wp_easycart_language( )->get_text( 'product_details', 'product_details_search' ); ?>" />
```

### ⚫ XSS — `design/layout/base-responsive-v3/ec_product_page.php:579` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/design/layout/base-responsive-v3/ec_product_page.php
+++ b/design/layout/base-responsive-v3/ec_product_page.php
@@ -579 +579 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="<?php echo esc_attr( $this->get_current_url( ) ); ?>" class="dashicons dashicons-no<?php echo ( isset( $_GET['ec_search'] ) && '' != $_GET['ec_search'] ) ? '' : ' ec_product_sidebar_search_clear_hide'; ?>"></a>
```

### ⚫ XSS — `inc/classes/account/ec_accountpage.php:394` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/account/ec_accountpage.php
+++ b/inc/classes/account/ec_accountpage.php
@@ -394 +394 @@
+			// FIX: esc_html( $_GET['ec_page'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<input type=\"hidden\" name=\"ec_goto_page\" value=\"" . esc_attr( sanitize_key( $_GET['ec_page'] ) ) . "\" />";
```

### ⚫ XSS — `inc/classes/account/ec_accountpage.php:397` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/account/ec_accountpage.php
+++ b/inc/classes/account/ec_accountpage.php
@@ -397 +397 @@
+			// FIX: esc_html( $_GET['order_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<input type=\"hidden\" name=\"ec_order_id\" value=\"" . esc_attr( (int) $_GET['order_id'] ) . "\" />";
```

### ⚫ XSS — `inc/classes/account/ec_accountpage.php:400` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/account/ec_accountpage.php
+++ b/inc/classes/account/ec_accountpage.php
@@ -400 +400 @@
+			// FIX: esc_html( $_GET['subscription_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<input type=\"hidden\" name=\"ec_subscription_id\" value=\"" . esc_attr( (int) $_GET['subscription_id'] ) . "\" />";
```

### ⚫ HEADER_INJECTION — `inc/classes/account/ec_accountpage.php:1988` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/account/ec_accountpage.php
+++ b/inc/classes/account/ec_accountpage.php
@@ -1988 +1988 @@
+					// FIX: strip CR/LF and sanitize before header( $_POST['subscription_id'] )
 					header( "location: " . esc_url_raw( wpeasycart_links()->get_account_page( 'subscription_details', array( 'subscription_id' => (int) $_POST['subscription_id'], 'account_error' => 'subscription_update_failed', 'errcode' => '01' ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/account/ec_accountpage.php:2000` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/account/ec_accountpage.php
+++ b/inc/classes/account/ec_accountpage.php
@@ -2000 +2000 @@
+				// FIX: strip CR/LF and sanitize before header( $_POST['subscription_id'] )
 				header( "location: " . esc_url_raw( wpeasycart_links()->get_account_page( 'subscription_details', array( 'subscription_id' => (int) $_POST['subscription_id'], 'account_success' => 'subscription_updated' ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/account/ec_accountpage.php:2003` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/account/ec_accountpage.php
+++ b/inc/classes/account/ec_accountpage.php
@@ -2003 +2003 @@
+				// FIX: strip CR/LF and sanitize before header( $_POST['subscription_id'] )
 				header( "location: " . esc_url_raw( wpeasycart_links()->get_account_page( 'subscription_details', array( 'subscription_id' => (int) $_POST['subscription_id'], 'account_error' => 'subscription_update_failed', 'errcode' => '03' ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/account/ec_accountpage.php:2007` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/account/ec_accountpage.php
+++ b/inc/classes/account/ec_accountpage.php
@@ -2007 +2007 @@
+			// FIX: strip CR/LF and sanitize before header( $_POST['subscription_id'] )
 			header( "location: " . esc_url_raw( wpeasycart_links()->get_account_page( 'subscription_details', array( 'subscription_id' => (int) $_POST['subscription_id'], 'account_error' => 'subscription_update_failed', 'errcode' => '04' ) ) ) );
```

### ⚫ XSS — `inc/classes/cart/ec_cartitem.php:1132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartitem.php
+++ b/inc/classes/cart/ec_cartitem.php
@@ -1132 +1132 @@
+				// FIX: esc_html( $_GET['ec_page'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<form action="' . esc_attr( wpeasycart_links()->get_cart_page( esc_attr( htmlspecialchars( sanitize_key( $_GET['ec_page'] ), ENT_QUOTES ) ) ) ) . '" method="post">';
```

### ⚫ XSS — `inc/classes/cart/ec_cartitem.php:1168` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartitem.php
+++ b/inc/classes/cart/ec_cartitem.php
@@ -1168 +1168 @@
+			// FIX: esc_html( $_GET['ec_page'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<form action="' . esc_attr( wpeasycart_links()->get_cart_page( esc_attr( htmlspecialchars( sanitize_key( $_GET['ec_page'] ), ENT_QUOTES ) ) ) ) . '" method="post">';
```

### ⚫ XSS — `inc/classes/cart/ec_cartpage.php:402` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -402 +402 @@
+			// FIX: esc_html( $success_notes[ sanitize_key( $_GET['ec_cart_success'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<div class=\"ec_cart_success\"><div>" . esc_attr( $success_notes[ sanitize_key( $_GET['ec_cart_success'] ) ] ) . "</div></div>";
```

### ⚫ XSS — `inc/classes/cart/ec_cartpage.php:433` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -433 +433 @@
+			// FIX: esc_html( $error_notes[ sanitize_key( $_GET['ec_cart_error'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<div class=\"ec_cart_error\"><div>" . esc_attr( $error_notes[ sanitize_key( $_GET['ec_cart_error'] ) ] ) . "</div></div>";
```

### ⚫ SQLI — `inc/classes/cart/ec_cartpage.php:838` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -838 +838 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $invoice )   /* never interpolate raw */
 			$invoice = $invoice = $wpdb->get_row( $wpdb->prepare( "SELECT ec_order.* FROM ec_order, ec_orderstatus WHERE guest_key = %s AND ec_orderstatus.status_id = ec_order.orderstatus_id AND ec_orderstatus.is_approved = 0", sanitize_key( $_GET['ec_guest_key'] ) ) );
```

### ⚫ XSS — `inc/classes/cart/ec_cartpage.php:2028` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -2028 +2028 @@
+		// FIX: esc_html( $_GET['subscription'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<form action=\"". esc_url( wpeasycart_links()->get_cart_page( 'subscription_info', array( 'subscription' => esc_attr( sanitize_text_field( $_GET['subscription'] ) ) ) ) ) . "\" method=\"post\">";
```

### ⚫ XSS — `inc/classes/cart/ec_cartpage.php:2033` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -2033 +2033 @@
+			// FIX: esc_html( $_GET['subscription'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<input type=\"hidden\" name=\"ec_cart_subscription\" value=\"" . esc_attr( sanitize_text_field( $_GET['subscription'] ) ) . "\" />";
```

### ⚫ XSS — `inc/classes/cart/ec_cartpage.php:2046` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -2046 +2046 @@
+			// FIX: esc_html( $_GET['subscription'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<input type=\"hidden\" name=\"ec_cart_subscription\" value=\"" . esc_attr( sanitize_text_field( $_GET['subscription'] ) ) . "\" />";
```

### ⚫ XSS — `inc/classes/cart/ec_cartpage.php:2086` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -2086 +2086 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<a href=\"" . esc_attr( $this->cart_page . $this->permalink_divider ) . "ec_cart_action=logout&subscription=" . esc_attr( sanitize_text_field( $_GET['subscription'] ) ) . "\" class=\"ec_cart_login_complete_logout_link\">" . esc_attr( $input ) . "</a>";
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:4908` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -4908 +4908 @@
+			// FIX: strip CR/LF and sanitize before header( $this )
 			header( "location: " . $this->store_page . $this->permalink_divider . "model_number=" . sanitize_text_field( $_POST['model_number'] ) . "&ec_store_error=minquantity" );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:5096` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -5096 +5096 @@
+					// FIX: strip CR/LF and sanitize before header( $return_url )
 					header( "location: " . $return_url . $divider . "ec_store_success=addtocart&model=" . sanitize_text_field( $_POST['model_number'] ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:5610` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -5610 +5610 @@
+			// FIX: strip CR/LF and sanitize before header( $_GET['ec_page'] )
 			header( "location: " . esc_url_raw( wpeasycart_links()->get_cart_page( htmlspecialchars( sanitize_key( $_GET['ec_page'] ), ENT_QUOTES ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:5627` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -5627 +5627 @@
+			// FIX: strip CR/LF and sanitize before header( $_GET['ec_page'] )
 			header( "location: " . esc_url_raw( wpeasycart_links()->get_cart_page( htmlspecialchars( sanitize_key( $_GET['ec_page'] ), ENT_QUOTES ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:7705` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7705 +7705 @@
+			// FIX: strip CR/LF and sanitize before header( $_POST['order_id'] )
 			header( "location: " . esc_url_raw( wpeasycart_links()->get_cart_page( 'checkout_success', array( 'order_id' => (int) $_POST['order_id'] ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:7747` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7747 +7747 @@
+			// FIX: strip CR/LF and sanitize before header( $_POST['order_id'] )
 			header( "location: " . esc_url_raw( wpeasycart_links()->get_cart_page( 'checkout_success', array( 'order_id' => (int) $_POST['order_id'] ) ) ) );
```

### ⚫ SQLI — `inc/classes/cart/ec_cartpage.php:7761` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7761 +7761 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order )   /* never interpolate raw */
 		$order = $wpdb->get_row( $wpdb->prepare( "SELECT ec_order.order_id FROM ec_order, ec_orderstatus WHERE ec_order.order_id = %d AND ec_order.orderstatus_id = ec_orderstatus.status_id AND ec_orderstatus.is_approved = 1", (int) $_GET['order_id'] ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:7763` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7763 +7763 @@
+			// FIX: strip CR/LF and sanitize before header( $_GET['order_id'] )
 			header( "location: " . esc_url_raw( wpeasycart_links()->get_cart_page( 'checkout_success', array( 'order_id' => (int) $_GET['order_id'] ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:7785` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7785 +7785 @@
+				// FIX: strip CR/LF and sanitize before header( $_GET['order_id'] )
 				header( "location: " . esc_url_raw( wpeasycart_links()->get_cart_page( 'checkout_success', array( 'order_id' => (int) $_GET['order_id'] ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:7819` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7819 +7819 @@
+			// FIX: strip CR/LF and sanitize before header( $_POST['ORDER_ID'] )
 			header( "location: " . esc_url_raw( wpeasycart_links()->get_cart_page( 'checkout_success', array( 'order_id' => (int) $_POST['ORDER_ID'] ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:7894` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7894 +7894 @@
+		// FIX: strip CR/LF and sanitize before header( $_GET['order_id'] )
 		header( "location: " . esc_url_raw( wpeasycart_links()->get_cart_page( 'checkout_success', array( 'order_id' => (int) $_GET['order_id'] ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:7909` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7909 +7909 @@
+						// FIX: strip CR/LF and sanitize before header( $_POST['ec_cart_subscription'] )
 						header( 'location: ' . esc_url_raw( wpeasycart_links()->get_cart_page( 'subscription_info', array( 'subscription' => sanitize_text_field( $_POST['ec_cart_subscription'] ), 'ec_cart_error' => 'login_failed' ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:7976` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -7976 +7976 @@
+						// FIX: strip CR/LF and sanitize before header( $_POST['ec_cart_subscription'] )
 						header( 'location: ' . esc_url_raw( wpeasycart_links()->get_cart_page( 'subscription_info', array( 'ec_cart_error' => 'not_activated', 'subscription' => sanitize_text_field( $_POST['ec_cart_subscription'] ) ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:8003` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -8003 +8003 @@
+						// FIX: strip CR/LF and sanitize before header( $_POST['ec_cart_subscription'] )
 						header( 'location: ' . esc_url_raw( wpeasycart_links()->get_cart_page( 'subscription_info', array( 'subscription' => sanitize_text_field( $_POST['ec_cart_subscription'] ) ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:8073` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -8073 +8073 @@
+						// FIX: strip CR/LF and sanitize before header( $_POST['ec_cart_subscription'] )
 						header( 'location: ' . esc_url_raw( wpeasycart_links()->get_cart_page( 'subscription_info', array( 'subscription' => sanitize_text_field( $_POST['ec_cart_subscription'] ) ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:8083` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -8083 +8083 @@
+						// FIX: strip CR/LF and sanitize before header( $_POST['ec_cart_model_number'] )
 						header( 'location: ' . esc_url_raw( wpeasycart_links()->get_cart_page( 'subscription_info', array( 'subscription' => sanitize_text_field( $_POST['ec_cart_model_number'] ) ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:8119` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -8119 +8119 @@
+						// FIX: strip CR/LF and sanitize before header( $_POST['ec_cart_subscription'] )
 						header( 'location: ' . esc_url_raw( wpeasycart_links()->get_cart_page( 'subscription_info', array( 'subscription' => sanitize_text_field( $_POST['ec_cart_subscription'] ), 'ec_cart_error' => 'login_failed' ) ) ) );
```

### ⚫ HEADER_INJECTION — `inc/classes/cart/ec_cartpage.php:8217` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/cart/ec_cartpage.php
+++ b/inc/classes/cart/ec_cartpage.php
@@ -8217 +8217 @@
+			// FIX: strip CR/LF and sanitize before header( $_GET['subscription'] )
 			header( "location: " . esc_url_raw( wpeasycart_links()->get_cart_page( 'subscription_info', array( 'subscription' => sanitize_text_field( $_GET['subscription'] ) ) ) ) );
```

### ⚫ SQLI — `inc/classes/core/ec_coupons.php:32` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/core/ec_coupons.php
+++ b/inc/classes/core/ec_coupons.php
@@ -32 +32 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $product )   /* never interpolate raw */
 					$product = $wpdb->get_row( $wpdb->prepare( "SELECT product_id, manufacturer_id FROM ec_product WHERE model_number=  %s", sanitize_text_field( $_GET['subscription'] ) ) );
```

### ⚫ XSS — `inc/classes/core/ec_product.php:697` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/core/ec_product.php
+++ b/inc/classes/core/ec_product.php
@@ -697 +697 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<a href=\"" . esc_attr( $this->store_page . $this->permalink_divider ) . "menuid=" . esc_attr( (int) $_GET['menuid'] ) . "&menu=" . esc_attr( (int) $_GET['menu'] ) . "\" class=\"ec_product_title_link\">" . esc_attr( (int) $_GET['menu'] ) . "</a>" . esc_attr( $divider );
```

### ⚫ XSS — `inc/classes/core/ec_product.php:701` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/core/ec_product.php
+++ b/inc/classes/core/ec_product.php
@@ -701 +701 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<a href=\"" . esc_attr( $this->store_page . $this->permalink_divider ) . "submenuid=" . esc_attr( (int) $_GET['submenuid'] ) . "&submenu=" . esc_attr( (int) $_GET['submenu'] ) . "\" class=\"ec_product_title_link\">" . esc_attr( (int) $_GET['submenu'] ) . "</a>" . esc_attr( $divider );
```

### ⚫ XSS — `inc/classes/core/ec_product.php:705` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/core/ec_product.php
+++ b/inc/classes/core/ec_product.php
@@ -705 +705 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<a href=\"" . esc_attr( $this->store_page . $this->permalink_divider ) . "subsubmenuid=" . esc_attr( (int) $_GET['subsubmenuid'] ) . "&subsubmenu=" . esc_attr( (int) $_GET['subsubmenu'] ) . "\" class=\"ec_product_title_link\">" . esc_attr( (int) $_GET['subsubmenu'] ) . "</a>" . esc_attr( $divider );
```

### ⚫ XSS — `inc/classes/core/ec_product.php:1807` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/core/ec_product.php
+++ b/inc/classes/core/ec_product.php
@@ -1807 +1807 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<form action=\"" . esc_attr( $this->store_page . $this->permalink_divider ) . "model_number=" . esc_attr( $this->model_number ) . "&optionitem_id=" . esc_attr( (int) $_GET['optionitem_id'] ) . "\" method=\"post\" id=\"customer_review_form\">";
```

### ⚫ XSS — `inc/classes/store/ec_storepage.php:157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/store/ec_storepage.php
+++ b/inc/classes/store/ec_storepage.php
@@ -157 +157 @@
+			// FIX: esc_html( $success_notes[ sanitize_key( $_GET['ec_store_success'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<div class=\"ec_cart_success\"><div>" . esc_attr( $success_notes[ sanitize_key( $_GET['ec_store_success'] ) ] ) . "</div></div>";
```

### ⚫ XSS — `inc/classes/store/ec_storepage.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/store/ec_storepage.php
+++ b/inc/classes/store/ec_storepage.php
@@ -159 +159 @@
+			// FIX: esc_html( $title )   /* or esc_attr / wp_kses_post depending on context */
 			echo "<div class=\"ec_cart_success\"><div>" . esc_attr( str_replace( "[prod_title]", wp_easycart_language( )->convert_text( $title ), esc_attr( $success_notes[ sanitize_key( $_GET['ec_store_success'] ) ] ) ) ) . " ";
```

### ⚫ XSS — `inc/classes/store/ec_storepage.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/classes/store/ec_storepage.php
+++ b/inc/classes/store/ec_storepage.php
@@ -170 +170 @@
+		// FIX: esc_html( $error_notes[ sanitize_key( $_GET['ec_store_error'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo "<div class=\"ec_cart_error\"><div>" . esc_attr( $error_notes[ sanitize_key( $_GET['ec_store_error'] ) ] ) . "</div></div>";
```

### ⚫ HEADER_INJECTION — `inc/ec_config.php:17` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/ec_config.php
+++ b/inc/ec_config.php
@@ -17 +17 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['REQUEST_URI'] )
 		header( 'Location: ' . sanitize_text_field( $_SERVER['REQUEST_URI'] ) );
```

### ⚫ HEADER_INJECTION — `inc/ec_config.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/ec_config.php
+++ b/inc/ec_config.php
@@ -27 +27 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['REQUEST_URI'] )
 		header( 'Location: ' . strtok( sanitize_text_field( $_SERVER['REQUEST_URI'] ), '?' ) );
```

### ⚫ HEADER_INJECTION — `inc/ec_config.php:36` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/ec_config.php
+++ b/inc/ec_config.php
@@ -36 +36 @@
+		// FIX: strip CR/LF and sanitize before header( $_POST['ec_currency_conversion'] )
 		setcookie( 'ec_convert_to', htmlspecialchars( sanitize_text_field( $_POST['ec_currency_conversion'] ), ENT_QUOTES ), time( ) + ( 3600 * 24 * 30 ), defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/', defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ? COOKIE_DOMAIN : '' );
```

### ⚫ HEADER_INJECTION — `inc/ec_config.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/ec_config.php
+++ b/inc/ec_config.php
@@ -37 +37 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['REQUEST_URI'] )
 		header( 'Location: ' . sanitize_text_field( $_SERVER['REQUEST_URI'] ) );
```

### ⚫ HEADER_INJECTION — `inc/ec_config.php:42` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/ec_config.php
+++ b/inc/ec_config.php
@@ -42 +42 @@
+		// FIX: strip CR/LF and sanitize before header( $_GET['eccurrency'] )
 		setcookie( 'ec_convert_to', htmlspecialchars( sanitize_text_field( $_GET['eccurrency'] ), ENT_QUOTES ), time( ) + ( 3600 * 24 * 30 ), defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/', defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ? COOKIE_DOMAIN : '' );
```

### ⚫ HEADER_INJECTION — `inc/ec_config.php:43` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/ec_config.php
+++ b/inc/ec_config.php
@@ -43 +43 @@
+		// FIX: strip CR/LF and sanitize before header( $_SERVER['REQUEST_URI'] )
 		header( 'Location: ' . preg_replace( "/eccurrency\=[a-zA-Z]+/m", "", sanitize_text_field( $_SERVER['REQUEST_URI'] ) ) );
```

### ⚫ XSS — `wpeasycart.php:432` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -432 +432 @@
+		// FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
 		$db->insert_response( (int) $_GET['order_id'], 1, "Dwolla Third Party", print_r( $_GET, true ) );
```

### ⚫ HEADER_INJECTION — `wpeasycart.php:433` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -433 +433 @@
+		// FIX: strip CR/LF and sanitize before header( $_GET['order_id'] )
 		header( "location: " . esc_url_raw( wpeasycart_links()->get_account_page( 'order_details', array( 'order_id' => (int) $_GET['order_id'], 'ec_error' => 'dwolla_error' ) ) ) );
```

### ⚫ SQLI — `wpeasycart.php:455` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -455 +455 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_order_log( order_id, order_log_key ) VALUES( %d, "order-stock-update" )', (int) $_GET['order_id'] ) );
```

### ⚫ SQLI — `wpeasycart.php:457` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -457 +457 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_order_log_meta( order_log_id, order_id, order_log_meta_key, order_log_meta_value ) VALUES( %d, %d, "product_id", %s )', $order_log_id, (int) $_GET['order_id'], $orderdetail->product_id ) );
```

### ⚫ SQLI — `wpeasycart.php:458` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -458 +458 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $wpdb->prepare( 'INSERT INTO ec_order_log_meta( order_log_id, order_id, order_log_meta_key, order_log_meta_value ) VALUES( %d, %d, "quantity", %s )', $order_log_id, (int) $_GET['order_id'], '-' . $orderdetail->quantity ) );
```

### ⚫ HEADER_INJECTION — `wpeasycart.php:468` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -468 +468 @@
+			// FIX: strip CR/LF and sanitize before header( $_GET['order_id'] )
 			header( "location: " . esc_url_raw( wpeasycart_links()->get_cart_page( 'checkout_success', array( 'order_id' => (int) $_GET['order_id'] ) ) ) );
```

### ⚫ XSS — `wpeasycart.php:472` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -472 +472 @@
+			// FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
 			$db->insert_response( (int) $_GET['order_id'], 1, "Dwolla Third Party", print_r( $_GET, true ) );
```

### ⚫ HEADER_INJECTION — `wpeasycart.php:473` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -473 +473 @@
+			// FIX: strip CR/LF and sanitize before header( $_GET['order_id'] )
 			header( "location: " . esc_url_raw( wpeasycart_links()->get_account_page( 'order_details', array( 'order_id' => (int) $_GET['order_id'], 'ec_error' => 'dwolla_error' ) ) ) );
```

### ⚫ SQLI — `wpeasycart.php:529` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -529 +529 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 		$order_id = $wpdb->get_var( $wpdb->prepare( "SELECT ec_order.order_id FROM ec_order WHERE ec_order.nets_transaction_id = %s", sanitize_text_field( $_GET['transactionId'] ) ) );
```

### ⚫ SQLI — `wpeasycart.php:575` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -575 +575 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $product )   /* never interpolate raw */
 		$product = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ec_product WHERE model_number = %s', sanitize_text_field( $_GET['ec_add_to_cart'] ) ) );
```

### ⚫ HEADER_INJECTION — `wpeasycart.php:662` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -662 +662 @@
+				// FIX: strip CR/LF and sanitize before header( $storepage )
 				header( "location: " . esc_url_raw( $storepage . "?model_number=" . htmlspecialchars( sanitize_text_field( $_GET['ec_add_to_cart'] ), ENT_QUOTES ) ) );
```

### ⚫ HEADER_INJECTION — `wpeasycart.php:719` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -719 +719 @@
+				// FIX: strip CR/LF and sanitize before header( $storepage )
 				header( "location: " . esc_url_raw( $storepage . "?model_number=" . htmlspecialchars( sanitize_text_field( $_GET['ec_add_to_cart'] ), ENT_QUOTES ) ) );
```

### ⚫ HEADER_INJECTION — `wpeasycart.php:817` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -817 +817 @@
+			// FIX: strip CR/LF and sanitize before header( $storepage )
 			header( "location: " . esc_url_raw( $storepage . "?model_number=" . htmlspecialchars( sanitize_text_field( $_GET['ec_add_to_cart'] ), ENT_QUOTES ) ) );
```

### ⚫ HEADER_INJECTION — `wpeasycart.php:832` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -832 +832 @@
+			// FIX: strip CR/LF and sanitize before header( $storepage )
 			header( "location: " . esc_url_raw( $storepage . "?model_number=" . htmlspecialchars( sanitize_text_field( $_GET['model_number'] ), ENT_QUOTES ) ) );
```

### ⚫ SQLI — `wpeasycart.php:840` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -840 +840 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $tempcart_row )   /* never interpolate raw */
 		$tempcart_row = $wpdb->get_row( $wpdb->prepare( "SELECT ec_tempcart.session_id FROM ec_tempcart, ec_tempcart_data WHERE ec_tempcart.session_id = %s AND ec_tempcart_data.session_id = ec_tempcart.session_id AND ec_tempcart_data.email = %s", sanitize_text_field( $_GET['ec_load_tempcart'] ), sanitize_email( $_GET['ec_load_email'] ) ) );
```

### ⚫ XSS — `wpeasycart.php:1624` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -1624 +1624 @@
+	// FIX: esc_html( $cart_page )   /* or esc_attr / wp_kses_post depending on context */
 	echo '<div id="wpeasycart_cart_holder" style="position:relative; width:100%; min-height:350px;" data-cart-page="' . esc_js( $cart_page ) . '" data-success-code="' . ( ( isset( $_GET['ec_cart_success'] ) && sanitize_text_field( $_GET['ec_cart_success'] ) == 'account_created' ) ? 'account_created' : '' ) . '" data-error-code="' . ( ( isset( $_GET['ec_cart_error'] ) && in_array( $_GET['ec_cart_error'], $error_codes ) ) ? esc_js( sanitize_text_field( $_GET['ec_cart_error'] ) ) : '' ) . '" data-language="' . esc_attr( sanitize_text_field( $language ) ) . '" data-nonce="' . esc_attr( wp_create_nonce( 'wp-easycart-get-dynamic-cart-page' ) ) . '"><style>
```

### ⚫ XSS — `wpeasycart.php:4616` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -4616 +4616 @@
+		// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:4646` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -4646 +4646 @@
+		// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:4758` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -4758 +4758 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:4778` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -4778 +4778 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:4887` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -4887 +4887 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:4962` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -4962 +4962 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:5075` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -5075 +5075 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:5116` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -5116 +5116 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:5190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -5190 +5190 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:5240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -5240 +5240 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:5317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -5317 +5317 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:5366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -5366 +5366 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:6658` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -6658 +6658 @@
+	// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 	echo json_encode( $result );
```

### ⚫ XSS — `wpeasycart.php:6725` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -6725 +6725 @@
+	// FIX: esc_html( $db )   /* or esc_attr / wp_kses_post depending on context */
 	echo esc_attr( ( $db->submit_customer_review( $product_id, $rating, $title, $description, $GLOBALS['ec_user']->user_id ) ) ? '1' : '0' );
```

### ⚫ SQLI — `wpeasycart.php:6874` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -6874 +6874 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $order )   /* never interpolate raw */
 	$order = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM ec_order WHERE gateway_transaction_id = %s", $stripe_pi_response->id . ':' . $stripe_pi_response->client_secret ) );
```

### ⚫ XSS — `wpeasycart.php:6999` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -6999 +6999 @@
+		// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 		echo json_encode( $result );
```

### ⚫ SQLI — `wpeasycart.php:7015` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -7015 +7015 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $order )   /* never interpolate raw */
 	$order = $wpdb->get_row( $wpdb->prepare( "SELECT ec_order.order_id FROM ec_order, ec_orderstatus WHERE ec_order.gateway_transaction_id = %s AND ec_order.orderstatus_id = ec_orderstatus.status_id AND is_approved = 1", sanitize_text_field( $_POST['source'] . ':' . $_POST['client_secret'] ) ) );
```

### ⚫ SQLI — `wpeasycart.php:7016` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -7016 +7016 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $failed_order )   /* never interpolate raw */
 	$failed_order = $wpdb->get_row( $wpdb->prepare( "SELECT ec_order.order_id FROM ec_order WHERE ec_order.gateway_transaction_id = %s", sanitize_text_field( $_POST['source'] . ':' . $_POST['client_secret'] ) ) );
```

### ⚫ SQLI — `wpeasycart.php:7045` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -7045 +7045 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $order )   /* never interpolate raw */
 	$order = $wpdb->get_row( $wpdb->prepare( "SELECT ec_order.order_id, ec_orderstatus.is_approved FROM ec_order, ec_orderstatus WHERE ec_order.gateway_transaction_id = %s AND ec_order.orderstatus_id = ec_orderstatus.status_id", sanitize_text_field( $_POST['source'] . ':' . $_POST['client_secret'] ) ) );
```

### ⚫ SQLI — `wpeasycart.php:7200` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -7200 +7200 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( "UPDATE ec_product SET ec_product.description = %s WHERE ec_product.product_id = %d", $description, $product_id ) );
```

### ⚫ SQLI — `wpeasycart.php:7216` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -7216 +7216 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $wpdb->prepare( "UPDATE ec_product SET ec_product.specifications = %s WHERE ec_product.product_id = %d", $specifications, $product_id ) );
```

### ⚫ SQLI — `wpeasycart.php:7646` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -7646 +7646 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $location )   /* never interpolate raw */
 	$location = $wpdb->get_row( $wpdb->prepare( 'SELECT * FROM ec_location WHERE location_id = %d', (int) $_POST['location_id'] ) );
```

### ⚫ SQLI — `wpeasycart.php:9289` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9289 +9289 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $product )   /* never interpolate raw */
 		$product = $wpdb->get_row( $wpdb->prepare( "SELECT product_id FROM ec_product WHERE model_number = %s", sanitize_text_field( $_GET['model_number'] ) ) );
```

### ⚫ SQLI — `wpeasycart.php:9329` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9329 +9329 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( "UPDATE ec_user SET password = %s WHERE user_id = %d", $password, $user_id ) );
```

### ⚫ SQLI — `wpeasycart.php:9342` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9342 +9342 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $wpdb->prepare( "INSERT INTO ec_user( email, password ) VALUES( %s, %s )", $data['user_email'], $password ) );
```

### ⚫ SQLI — `wpeasycart.php:9348` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wpeasycart.php
+++ b/wpeasycart.php
@@ -9348 +9348 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 				$wpdb->query( $wpdb->prepare( "UPDATE ec_user SET email = %s WHERE user_id = %d", $data['user_email'], $user_id ) );
```

---

```
======================================
Round Summary

Target:          wp-easycart
Version:         5.9.1
Finding:         header_injection via setcookie
Status:          likely_true_positive
Candidates:      46  FalsePositives(x-verified): 264
Root Cause:      setcookie( 'wpeasycart_admin_perpage', (int) $_GET['perpage'], time() + ( 3600 *
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
