# Vulnerability Scan Report — `usc-e-shop` v2.11.33

- Generated: 2026-08-06 01:22:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `715d84f498697f552f940c604923668005cd7b5d2bd70652bcefdfe9ed1f1cce`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 41 |
| 🟡 likely_true_positive_semgrep | 21 |
| 🔶 axis_review | 21 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 85 |
| 🔵 inconclusive_authgated | 26 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 153 |
| ⚫ likely_false_positive | 131 |

## Findings (candidates / confirmed)

### 🟠 XSS — `classes/PaymentESCOTT.class.php:824` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/PaymentESCOTT.class.php
+++ b/classes/PaymentESCOTT.class.php
@@ -824 +824 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[' . $this->acting_name . '] conv receipted : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🟠 XSS — `classes/PaymentESCOTT.class.php:826` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/PaymentESCOTT.class.php
+++ b/classes/PaymentESCOTT.class.php
@@ -826 +826 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[' . $this->acting_name . '] conv receipted order_id error : '.print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🟠 SQLI — `classes/orderList.class.php:519` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_var with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/classes/orderList.class.php
+++ b/classes/orderList.class.php
@@ -519 +519 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 $res            = $wpdb->get_var( $query );
```

### 🟠 XSS — `classes/paymentESCOTT.main.class.php:3182` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/paymentESCOTT.main.class.php
+++ b/classes/paymentESCOTT.main.class.php
@@ -3182 +3182 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				usces_log( '[' . $this->acting_name . '] 4MemChg NG : ' . print_r( $post_data, true ), 'acting_transaction.log' );
```

### 🟠 XSS — `classes/paymentPaygent.class.php:5268` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -5268 +5268 @@
+				// FIX: esc_html( $_GET['result'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="result" value="' . $_GET['result'] . '" />' . "\n";
```

### 🟠 XSS — `classes/paymentPaygent.class.php:5271` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -5271 +5271 @@
+				// FIX: esc_html( $_GET['3ds_auth_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="3ds_auth_id" value="' . $_GET['3ds_auth_id'] . '" />' . "\n";
```

### 🟠 XSS — `classes/paymentPaygent.class.php:5274` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -5274 +5274 @@
+				// FIX: esc_html( $_GET['3dsecure_ds_transaction_id'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="3dsecure_ds_transaction_id" value="' . $_GET['3dsecure_ds_transaction_id'] . '" />' . "\n";
```

### 🟠 XSS — `classes/paymentPaygent.class.php:5277` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -5277 +5277 @@
+				// FIX: esc_html( $_GET['attempt_kbn'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="attempt_kbn" value="' . $_GET['attempt_kbn'] . '" />' . "\n";
```

### 🟠 XSS — `classes/paymentWelcart.class.php:1934` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -1934 +1934 @@
+					// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[WelcartPay] conv receipted : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🟠 XSS — `classes/paymentWelcart.class.php:1936` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -1936 +1936 @@
+					// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[WelcartPay] conv receipted order_id error : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🟠 XSS — `classes/paymentWelcart.class.php:2237` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -2237 +2237 @@
+									// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 									usces_log( '[WelcartPay] 4MemChg NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🟠 FILE_UPLOAD — `classes/paymentWelcart.class.php:6679` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-file-upload`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches move_uploaded_file with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -6679 +6679 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			if ( ! move_uploaded_file( $_FILES['atodene_upcsv']['tmp_name'], $path . $new_filename ) ) {
```

### 🟠 SQLI — `classes/usceshop.class.php:4452` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_var with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4452 +4452 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $pass )   /* never interpolate raw */
 			$pass  = $wpdb->get_var( $query );
```

### 🟠 SQLI — `classes/usceshop.class.php:4493` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4493 +4493 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 			$res = $wpdb->query( $query );
```

### 🟠 SQLI — `classes/usceshop.class.php:4505` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4505 +4505 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 				$res = $wpdb->query( $query );
```

### 🟠 SQLI — `classes/usceshop.class.php:4574` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4574 +4574 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 				$res = $wpdb->query( $query );
```

### 🟠 SQLI — `classes/usceshop.class.php:4657` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4657 +4657 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 				$res = $wpdb->query( $query );
```

### 🟠 SQLI — `classes/usceshop.class.php:4707` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_var with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4707 +4707 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $pass )   /* never interpolate raw */
 			$pass  = $wpdb->get_var( $query );
```

### 🟠 SQLI — `classes/usceshop.class.php:4748` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4748 +4748 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 			$res = $wpdb->query( $query );
```

### 🟠 SQLI — `classes/usceshop.class.php:4834` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_var with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4834 +4834 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $id )   /* never interpolate raw */
 				$id = $wpdb->get_var( $query );
```

### 🟠 SQLI — `classes/usceshop.class.php:4922` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches wpdb->get_row with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4922 +4922 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $member )   /* never interpolate raw */
 $member = $wpdb->get_row( $query, ARRAY_A );
```

### 🟠 DESERIALIZE — `classes/usceshop.class.php:4960` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4960 +4960 @@
+// FIX: json_decode($_SESSION['usces_member']) OR unserialize($_SESSION['usces_member'], ['allowed_classes' => false])
 $_SESSION['usces_member']['delivery']      = ! empty( $member['mem_delivery'] ) ? unserialize( $member['mem_delivery'] ) : '';
```

### 🟠 HEADER_INJECTION — `classes/usceshop.class.php:5412` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -5412 +5412 @@
+				// FIX: strip CR/LF and sanitize before header( $parse_url['scheme'] )
 				header( 'location: ' . $parse_url['scheme'] . '://' . $parse_url['host'] . $port . esc_url( $_POST['usces_referer'] ) . apply_filters( 'usces_filter_incart_redirect', '#cart_button', $post_id, $sku ) );
```

### 🟠 HEADER_INJECTION — `classes/usceshop.class.php:5414` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -5414 +5414 @@
+				// FIX: strip CR/LF and sanitize before header( $_POST['usces_referer'] )
 				header( 'location: ' . esc_url( $_POST['usces_referer'] ) . apply_filters( 'usces_filter_incart_redirect', '#cart_button', $post_id, $sku ) );
```

### 🟠 SQLI — `classes/usceshop.class.php:7925` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->get_var with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_var

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -7925 +7925 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 					$order_id        = $wpdb->get_var( $mquery );
```

### 🟠 XSS — `extensions/DataListUpgrade/data_list_upgrade.php:296` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/extensions/DataListUpgrade/data_list_upgrade.php
+++ b/extensions/DataListUpgrade/data_list_upgrade.php
@@ -296 +296 @@
+// FIX: esc_html( $line )   /* or esc_attr / wp_kses_post depending on context */
 print( mb_convert_encoding( $line, apply_filters( 'usces_filter_output_csv_encode', 'SJIS-win' ), 'UTF-8' ) );
```

### 🟠 XSS — `functions/datalist.php:319` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/functions/datalist.php
+++ b/functions/datalist.php
@@ -319 +319 @@
+// FIX: esc_html( $line )   /* or esc_attr / wp_kses_post depending on context */
 print( mb_convert_encoding( $line, apply_filters( 'usces_filter_output_csv_encode', 'SJIS-win' ), "UTF-8" ) );
```

### 🟠 HEADER_INJECTION — `functions/datalist.php:499` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [second-order stored->read]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/functions/datalist.php
+++ b/functions/datalist.php
@@ -499 +499 @@
+	// FIX: strip CR/LF and sanitize before header( $ext )
 	header( "Content-Disposition: attachment; filename=usces_product_list.".$ext );
```

### 🟠 XSS — `functions/datalist.php:501` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/functions/datalist.php
+++ b/functions/datalist.php
@@ -501 +501 @@
+// FIX: esc_html( $line )   /* or esc_attr / wp_kses_post depending on context */
 print( mb_convert_encoding( $line, apply_filters( 'usces_filter_output_csv_encode', 'SJIS-win' ), "UTF-8" ) );
```

### 🟠 XSS — `functions/filters.php:2678` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/functions/filters.php
+++ b/functions/filters.php
@@ -2678 +2678 @@
+	// FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
 	usces_log( 'Res: ' . print_r( $res, true ) . ' $_POST: ' . print_r( $_POST, true ) . ' $_GET: ' . print_r( $_GET, true ), 'db', 'member_delete', $mem_id );
```

### 🟠 DESERIALIZE — `functions/function.php:975` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -975 +975 @@
+// FIX: json_decode($checkfield) OR unserialize($checkfield, ['allowed_classes' => false])
 $checkfield = ! empty( $res ) ? unserialize( $res ) : array();
```

### 🟠 SQLI — `functions/function.php:1044` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1044 +1044 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res[0] )   /* never interpolate raw */
 		$res[0] = $wpdb->query( $query );
```

### 🟠 SQLI — `functions/function.php:1122` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wpdb->query with no sanitizer/guard on the path. Dataflow: SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->query

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1122 +1122 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res[0] )   /* never interpolate raw */
 	$res[0] = $wpdb->query( $query );
```

### 🟠 SQLI — `functions/function.php:1626` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches wpdb->query with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1626 +1626 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 			$res = $wpdb->query( $query );
```

### 🟠 XSS — `functions/function.php:1965` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1965 +1965 @@
+				// FIX: esc_html( $acting )   /* or esc_attr / wp_kses_post depending on context */
 				usces_log( $acting . ' entry data : ' . print_r( $entry, true ), 'acting_transaction.log' );
```

### 🟠 XSS — `functions/function.php:1968` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1968 +1968 @@
+				// FIX: esc_html( $acting )   /* or esc_attr / wp_kses_post depending on context */
 				usces_log( $acting . ' error : ' . print_r( $_REQUEST, true ), 'acting_transaction.log' );
```

### 🟠 XSS — `functions/function.php:2026` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -2026 +2026 @@
+				// FIX: esc_html( $acting )   /* or esc_attr / wp_kses_post depending on context */
 				usces_log( $acting . ' entry data : ' . print_r( $entry, true ), 'acting_transaction.log' );
```

### 🟠 DESERIALIZE — `includes/member_edit_form.php:82` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/member_edit_form.php
+++ b/includes/member_edit_form.php
@@ -82 +82 @@
+			// FIX: json_decode($csmb_meta[ $key ]) OR unserialize($csmb_meta[ $key ], ['allowed_classes' => false])
 			$csmb_meta[ $key ]['data'] = maybe_unserialize( $this->get_member_meta_value( 'csmb_' . $key, $member_id ) );
```

### 🟠 DESERIALIZE — `includes/member_edit_form.php:89` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/includes/member_edit_form.php
+++ b/includes/member_edit_form.php
@@ -89 +89 @@
+			// FIX: json_decode($admb_meta[ $key ]) OR unserialize($admb_meta[ $key ], ['allowed_classes' => false])
 			$admb_meta[ $key ]['data'] = maybe_unserialize( $this->get_member_meta_value( 'admb_' . $key, $member_id ) );
```

### 🟠 LFI — `includes/update_check.php:243` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** auth
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/update_check.php
+++ b/includes/update_check.php
@@ -243 +243 @@
+	// FIX: use an allowlist; validate_file($update_json) and restrict to a known base dir
 	$update_json = @file_get_contents( $json_path );
```

### 🟠 OPEN_REDIRECT — `includes/usces_item_master_edit.php:101` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/usces_item_master_edit.php
+++ b/includes/usces_item_master_edit.php
@@ -101 +101 @@
+		// FIX: wp_safe_redirect( wp_validate_redirect( $location, home_url() ) )
 		wp_redirect( $location );
```

### 🟡 SSRF — `classes/paymentPayPalCP.class.php:2334` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -2334 +2334 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response      = wp_remote_post( $api_request_url . '/v1/billing-agreements/agreement-tokens', $params );
```

### 🟡 SSRF — `classes/paymentPayPalCP.class.php:2451` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -2451 +2451 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $api_request_url . '/v2/checkout/orders', $params );
```

### 🟡 DESERIALIZE — `classes/paymentPayPalCP.class.php:4717` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -4717 +4717 @@
+// FIX: json_decode($delivery) OR unserialize($delivery, ['allowed_classes' => false])
 $delivery                      = unserialize( $order_data['order_delivery'] );
```

### 🟡 XSS — `classes/paymentWelcart.class.php:7154` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -7154 +7154 @@
+// FIX: esc_html( $line )   /* or esc_attr / wp_kses_post depending on context */
 print( mb_convert_encoding( $line, 'SJIS-win', 'UTF-8' ) ); // phpcs:ignore
```

### 🟡 DESERIALIZE — `extensions/GanbareTencho/GanbareTencho.class.php:222` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/extensions/GanbareTencho/GanbareTencho.class.php
+++ b/extensions/GanbareTencho/GanbareTencho.class.php
@@ -222 +222 @@
+// FIX: json_decode($delivery) OR unserialize($delivery, ['allowed_classes' => false])
 $delivery = unserialize( $data['order_delivery'] );
```

### 🟡 DESERIALIZE — `extensions/GanbareTencho/GanbareTencho.class.php:253` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/extensions/GanbareTencho/GanbareTencho.class.php
+++ b/extensions/GanbareTencho/GanbareTencho.class.php
@@ -253 +253 @@
+// FIX: json_decode($order_condition) OR unserialize($order_condition, ['allowed_classes' => false])
 $order_condition      = unserialize( $data['order_condition'] );
```

### 🟡 XSS — `extensions/GanbareTencho/GanbareTencho.class.php:343` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/extensions/GanbareTencho/GanbareTencho.class.php
+++ b/extensions/GanbareTencho/GanbareTencho.class.php
@@ -343 +343 @@
+// FIX: esc_html( $line )   /* or esc_attr / wp_kses_post depending on context */
 print( $line );
```

### 🟡 LFI — `functions/define_function.php:237` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/define_function.php
+++ b/functions/define_function.php
@@ -237 +237 @@
+// FIX: use an allowlist; validate_file($fpo) and restrict to a known base dir
 $fpo       = fopen( $file_path, 'r' );
```

### 🟡 DESERIALIZE — `functions/emails.php:1408` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/emails.php
+++ b/functions/emails.php
@@ -1408 +1408 @@
+// FIX: json_decode($checkfield) OR unserialize($checkfield, ['allowed_classes' => false])
 $checkfield = is_serialized( $res ) ? unserialize( $res ) : array();
```

### 🟡 DESERIALIZE — `functions/function.php:1069` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1069 +1069 @@
+// FIX: json_decode($old_deli) OR unserialize($old_deli, ['allowed_classes' => false])
 $old_deli = unserialize( $old_orderdata->order_delivery );
```

### 🟡 DESERIALIZE — `functions/hoock_func.php:517` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -517 +517 @@
+// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 $value                    = unserialize( $mvalue['meta_value'] );
```

### 🟡 DESERIALIZE — `functions/settlement_func.php:1032` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/settlement_func.php
+++ b/functions/settlement_func.php
@@ -1032 +1032 @@
+// FIX: json_decode($log) OR unserialize($log, ['allowed_classes' => false])
 $log   = unserialize( $data['log'] );
```

### 🟡 XSS — `functions/settlement_func.php:1053` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions/settlement_func.php
+++ b/functions/settlement_func.php
@@ -1053 +1053 @@
+// FIX: esc_html( $line )   /* or esc_attr / wp_kses_post depending on context */
 print( $line );
```

### 🟡 LFI — `includes/importer/csv-importer-class.php:841` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/importer/csv-importer-class.php
+++ b/includes/importer/csv-importer-class.php
@@ -841 +841 @@
+// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 $handle = fopen( $temp_file, 'r' );
```

### 🟡 DESERIALIZE — `includes/member_edit_form.php:361` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/member_edit_form.php
+++ b/includes/member_edit_form.php
@@ -361 +361 @@
+// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 $value = maybe_unserialize( $value );
```

### 🟡 DESERIALIZE — `includes/order_edit_form.php:159` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/order_edit_form.php
+++ b/includes/order_edit_form.php
@@ -159 +159 @@
+// FIX: json_decode($deli) OR unserialize($deli, ['allowed_classes' => false])
 $deli            = stripslashes_deep( maybe_unserialize( $data['order_delivery'] ) );
```

### 🟡 DESERIALIZE — `includes/order_edit_form.php:163` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/order_edit_form.php
+++ b/includes/order_edit_form.php
@@ -163 +163 @@
+// FIX: json_decode($ordercheck) OR unserialize($ordercheck, ['allowed_classes' => false])
 $ordercheck      = stripslashes_deep( maybe_unserialize( $data['order_check'] ) );
```

### 🟡 DESERIALIZE — `includes/order_edit_form.php:212` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/order_edit_form.php
+++ b/includes/order_edit_form.php
@@ -212 +212 @@
+// FIX: json_decode($csod_meta[ $key ]) OR unserialize($csod_meta[ $key ], ['allowed_classes' => false])
 $csod_meta[ $key ]['data'] = maybe_unserialize( $this->get_order_meta_value( $csod_key, $order_id ) );
```

### 🟡 DESERIALIZE — `includes/order_edit_form.php:229` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/order_edit_form.php
+++ b/includes/order_edit_form.php
@@ -229 +229 @@
+// FIX: json_decode($display_order_meta) OR unserialize($display_order_meta, ['allowed_classes' => false])
 $display_order_meta = maybe_unserialize( $order_meta['meta_value'] );
```

### 🟡 DESERIALIZE — `includes/order_edit_form.php:243` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/order_edit_form.php
+++ b/includes/order_edit_form.php
@@ -243 +243 @@
+// FIX: json_decode($cscs_meta[ $key ]) OR unserialize($cscs_meta[ $key ], ['allowed_classes' => false])
 $cscs_meta[ $key ]['data'] = maybe_unserialize( $this->get_order_meta_value( $cscs_key, $order_id ) );
```

### 🟡 DESERIALIZE — `includes/order_edit_form.php:251` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/order_edit_form.php
+++ b/includes/order_edit_form.php
@@ -251 +251 @@
+// FIX: json_decode($csde_meta[ $key ]) OR unserialize($csde_meta[ $key ], ['allowed_classes' => false])
 $csde_meta[ $key ]['data'] = maybe_unserialize( $this->get_order_meta_value( $csde_key, $order_id ) );
```

### 🟢 OPTIONS_WRITE — `classes/PaymentDSK.class.php:77` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/PaymentDSK.class.php
+++ b/classes/PaymentDSK.class.php
@@ -77 +77 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/PaymentDSK.class.php:292` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/PaymentDSK.class.php
+++ b/classes/PaymentDSK.class.php
@@ -292 +292 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/PaymentESCOTT.class.php:87` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/PaymentESCOTT.class.php
+++ b/classes/PaymentESCOTT.class.php
@@ -87 +87 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/PaymentESCOTT.class.php:563` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/PaymentESCOTT.class.php
+++ b/classes/PaymentESCOTT.class.php
@@ -563 +563 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/instantPaidyDashboard.class.php:649` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/instantPaidyDashboard.class.php
+++ b/classes/instantPaidyDashboard.class.php
@@ -649 +649 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/instantPaidyDashboard.class.php:668` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/instantPaidyDashboard.class.php
+++ b/classes/instantPaidyDashboard.class.php
@@ -668 +668 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/instantPaidyDashboard.class.php:737` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/instantPaidyDashboard.class.php
+++ b/classes/instantPaidyDashboard.class.php
@@ -737 +737 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/instantPaidyDashboard.class.php:814` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/instantPaidyDashboard.class.php
+++ b/classes/instantPaidyDashboard.class.php
@@ -814 +814 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentAnotherlane.class.php:79` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentAnotherlane.class.php
+++ b/classes/paymentAnotherlane.class.php
@@ -79 +79 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentAnotherlane.class.php:235` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentAnotherlane.class.php
+++ b/classes/paymentAnotherlane.class.php
@@ -235 +235 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentDigitalcheck.class.php:143` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentDigitalcheck.class.php
+++ b/classes/paymentDigitalcheck.class.php
@@ -143 +143 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentDigitalcheck.class.php:158` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentDigitalcheck.class.php
+++ b/classes/paymentDigitalcheck.class.php
@@ -158 +158 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentDigitalcheck.class.php:377` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentDigitalcheck.class.php
+++ b/classes/paymentDigitalcheck.class.php
@@ -377 +377 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentEpsilon.class.php:156` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentEpsilon.class.php
+++ b/classes/paymentEpsilon.class.php
@@ -156 +156 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentEpsilon.class.php:465` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentEpsilon.class.php
+++ b/classes/paymentEpsilon.class.php
@@ -465 +465 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentJPayment.class.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentJPayment.class.php
+++ b/classes/paymentJPayment.class.php
@@ -138 +138 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentJPayment.class.php:382` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentJPayment.class.php
+++ b/classes/paymentJPayment.class.php
@@ -382 +382 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentMizuho.class.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentMizuho.class.php
+++ b/classes/paymentMizuho.class.php
@@ -88 +88 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentMizuho.class.php:332` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentMizuho.class.php
+++ b/classes/paymentMizuho.class.php
@@ -332 +332 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentPaidy.class.php:146` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaidy.class.php
+++ b/classes/paymentPaidy.class.php
@@ -146 +146 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentPaidy.class.php:579` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaidy.class.php
+++ b/classes/paymentPaidy.class.php
@@ -579 +579 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentPayPalCP.class.php:236` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -236 +236 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentPayPalCP.class.php:1082` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -1082 +1082 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentPaygent.class.php:330` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -330 +330 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentPaygent.class.php:1917` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -1917 +1917 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentRemise.class.php:269` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentRemise.class.php
+++ b/classes/paymentRemise.class.php
@@ -269 +269 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentRemise.class.php:546` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentRemise.class.php
+++ b/classes/paymentRemise.class.php
@@ -546 +546 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentSBPS.class.php:155` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -155 +155 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentSBPS.class.php:1227` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -1227 +1227 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentTelecom.class.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentTelecom.class.php
+++ b/classes/paymentTelecom.class.php
@@ -86 +86 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentTelecom.class.php:299` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentTelecom.class.php
+++ b/classes/paymentTelecom.class.php
@@ -299 +299 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentWelcart.class.php:251` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -251 +251 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentZeus.class.php:327` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -327 +327 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/paymentZeus.class.php:1565` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -1565 +1565 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/usceshop.class.php:2008` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -2008 +2008 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 SQLI — `classes/usceshop.class.php:4848` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4848 +4848 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $member )   /* never interpolate raw */
 $member = $wpdb->get_row( $query, ARRAY_A );
```

### 🟢 DESERIALIZE — `classes/usceshop.class.php:4871` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4871 +4871 @@
+// FIX: json_decode($_SESSION['usces_member']) OR unserialize($_SESSION['usces_member'], ['allowed_classes' => false])
 $_SESSION['usces_member']['delivery']      = ! empty( $member['mem_delivery'] ) ? unserialize( $member['mem_delivery'] ) : '';
```

### 🟢 OPTIONS_WRITE — `classes/usceshop.class.php:6078` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -6078 +6078 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `classes/usceshop.class.php:6107` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -6107 +6107 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 HEADER_INJECTION — `classes/usceshop.class.php:8075` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -8075 +8075 @@
+// FIX: strip CR/LF and sanitize before header( $payment_url )
 header( 'location: ' . $payment_url . $getdata );
```

### 🟢 OPTIONS_WRITE — `extensions/DataListUpgrade/data_list_upgrade.php:238` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/extensions/DataListUpgrade/data_list_upgrade.php
+++ b/extensions/DataListUpgrade/data_list_upgrade.php
@@ -238 +238 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces_opt_member', $usces_opt_member );
```

### 🟢 OPTIONS_WRITE — `functions/datalist.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/datalist.php
+++ b/functions/datalist.php
@@ -86 +86 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces_opt_member', $usces_opt_member );
```

### 🟢 OPTIONS_WRITE — `functions/datalist.php:372` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/datalist.php
+++ b/functions/datalist.php
@@ -372 +372 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces_opt_order', $usces_opt_order );
```

### 🟢 OPTIONS_WRITE — `functions/define_function.php:1329` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/define_function.php
+++ b/functions/define_function.php
@@ -1329 +1329 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces_opt_item', $usces_opt_item );
```

### 🟢 RCE — `functions/define_function.php:1356` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/functions/define_function.php
+++ b/functions/define_function.php
@@ -1356 +1356 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $results ) + allowlist
 extract( $results );
```

### 🟢 RCE — `functions/define_function.php:1361` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/functions/define_function.php
+++ b/functions/define_function.php
@@ -1361 +1361 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $results ) + allowlist
 extract( $results );
```

### 🟢 RCE — `functions/define_function.php:1367` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/functions/define_function.php
+++ b/functions/define_function.php
@@ -1367 +1367 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $results ) + allowlist
 extract( $results );
```

### 🟢 RCE — `functions/define_function.php:1373` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [second-order stored->read]: taint reaches extract

**Suggested fix (diff):**

```diff
--- a/functions/define_function.php
+++ b/functions/define_function.php
@@ -1373 +1373 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $results ) + allowlist
 extract( $results );
```

### 🟢 FILE_DELETE — `functions/emails.php:1450` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/functions/emails.php
+++ b/functions/emails.php
@@ -1450 +1450 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $attachments );
```

### 🟢 FILE_DELETE — `functions/emails.php:1456` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/functions/emails.php
+++ b/functions/emails.php
@@ -1456 +1456 @@
+// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 wp_delete_file( $attachments );
```

### 🟢 FILE_UPLOAD — `functions/emails.php:1479` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [interprocedural (param $file)]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/functions/emails.php
+++ b/functions/emails.php
@@ -1479 +1479 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 $is_move  = move_uploaded_file( $file['tmp_name'], $filepath );
```

### 🟢 DESERIALIZE — `functions/function.php:2247` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $rand)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -2247 +2247 @@
+// FIX: json_decode($data) OR unserialize($data, ['allowed_classes' => false])
 $data  = unserialize( $datas['order_data'] );
```

### 🟢 XSS — `functions/function.php:2859` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -2859 +2859 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html; // no escape due to filter.
```

### 🟢 OPEN_REDIRECT — `functions/function.php:3346` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -3346 +3346 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $payPalURL, home_url() ) )
 header( 'Location: ' . $payPalURL );
```

### 🟢 HEADER_INJECTION — `functions/function.php:3346` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [second-order stored->read]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -3346 +3346 @@
+// FIX: strip CR/LF and sanitize before header( $payPalURL )
 header( 'Location: ' . $payPalURL );
```

### 🟢 DESERIALIZE — `functions/item_post.php:2614` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $country)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2614 +2614 @@
+// FIX: json_decode($prefs) OR unserialize($prefs, ['allowed_classes' => false])
 $prefs  = maybe_unserialize( $usces->options['province'] );
```

### 🟢 OPTIONS_WRITE — `functions/item_post.php:2679` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2679 +2679 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces_backup', $options );
```

### 🟢 OPTIONS_WRITE — `functions/item_post.php:2692` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2692 +2692 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:57` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $newvalue)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -57 +57 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option_name, $option_value );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:91` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $index/$newvalue)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -91 +91 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $option_name, $option_value );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:513` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -513 +513 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:561` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -561 +561 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:593` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -593 +593 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:627` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -627 +627 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:691` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -691 +691 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:759` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -759 +759 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:795` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -795 +795 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:818` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -818 +818 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:856` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -856 +856 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:890` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -890 +890 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 OPTIONS_WRITE — `functions/system_post.php:912` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -912 +912 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 XSS — `functions/template_func.php:3745` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $float)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/template_func.php
+++ b/functions/template_func.php
@@ -3745 +3745 @@
+// FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
 echo $res; // no escape due to filter.
```

### 🟢 LFI — `functions/template_func.php:5143` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/functions/template_func.php
+++ b/functions/template_func.php
@@ -5143 +5143 @@
+// FIX: use an allowlist; validate_file($rule1) and restrict to a known base dir
 $rule1 = sprintf( __( ' and include one or more %s', 'usces' ), $rules[0] );
```

### 🟢 LFI — `functions/template_func.php:5153` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/functions/template_func.php
+++ b/functions/template_func.php
@@ -5153 +5153 @@
+// FIX: use an allowlist; validate_file($rule1) and restrict to a known base dir
 $rule1 = sprintf( __( ' and include one or more %s', 'usces' ), $rule2 );
```

### 🟢 LFI — `functions/utility.php:53` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/functions/utility.php
+++ b/functions/utility.php
@@ -53 +53 @@
+// FIX: use an allowlist; validate_file($options['tax_mode']) and restrict to a known base dir
 $options['tax_mode'] = 'include';
```

### 🟢 OPTIONS_WRITE — `functions/utility.php:58` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/utility.php
+++ b/functions/utility.php
@@ -58 +58 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 DESERIALIZE — `functions/utility.php:74` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/utility.php
+++ b/functions/utility.php
@@ -74 +74 @@
+// FIX: json_decode($condition) OR unserialize($condition, ['allowed_classes' => false])
 $condition = maybe_unserialize( $order->order_condition );
```

### 🟢 LFI — `functions/utility.php:221` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/functions/utility.php
+++ b/functions/utility.php
@@ -221 +221 @@
+// FIX: use an allowlist; validate_file($options['tax_mode']) and restrict to a known base dir
 $options['tax_mode'] = 'include';
```

### 🟢 OPTIONS_WRITE — `functions/utility.php:226` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/functions/utility.php
+++ b/functions/utility.php
@@ -226 +226 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $options );
```

### 🟢 DESERIALIZE — `functions/utility.php:236` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/functions/utility.php
+++ b/functions/utility.php
@@ -236 +236 @@
+// FIX: json_decode($condition) OR unserialize($condition, ['allowed_classes' => false])
 $condition = maybe_unserialize( $order->order_condition );
```

### 🟢 XSS — `functions/utility.php:618` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/functions/utility.php
+++ b/functions/utility.php
@@ -618 +618 @@
+// FIX: esc_html( $old_payment )   /* or esc_attr / wp_kses_post depending on context */
 usces_log( 'old_payment : ' . print_r( $old_payment, true ), 'database_error.log' );
```

### 🟢 PATH_TRAVERSAL — `functions/utility.php:678` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $log)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/functions/utility.php
+++ b/functions/utility.php
@@ -678 +678 @@
+// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 fwrite( $fp, $log );
```

### 🟢 XSS — `functions/utility.php:1569` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $str)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/functions/utility.php
+++ b/functions/utility.php
@@ -1569 +1569 @@
+// FIX: esc_html( $str )   /* or esc_attr / wp_kses_post depending on context */
 echo $str; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟢 OPTIONS_WRITE — `includes/initial.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/initial.php
+++ b/includes/initial.php
@@ -70 +70 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces_zaiko_status', $stock_status_label );
```

### 🟢 OPTIONS_WRITE — `includes/initial.php:399` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/initial.php
+++ b/includes/initial.php
@@ -399 +399 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'usces', $usces_op );
```

### 🔵 FILE_UPLOAD — `classes/paymentPaygent.class.php:1651` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches move_uploaded_file, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -1651 +1651 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				$res      = move_uploaded_file( $upfile['tmp_name'], $acting_opts['certificate_path'] . '/' . $filename );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:2375` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -2375 +2375 @@
+							// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 							usces_log( '[WelcartPay] 1Search connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:2473` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -2473 +2473 @@
+					// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[WelcartPay] 1Capture connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:2571` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -2571 +2571 @@
+					// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[WelcartPay] 1Delete connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:2677` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -2677 +2677 @@
+					// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[WelcartPay] 1Change connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:2787` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -2787 +2787 @@
+						// FIX: esc_html( $operateid )   /* or esc_attr / wp_kses_post depending on context */
 						usces_log( '[WelcartPay] ' . $operateid . ' connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:2916` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -2916 +2916 @@
+					// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[WelcartPay] 1ReAuth connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:3129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -3129 +3129 @@
+					// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[WelcartPay] 2Add connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:3215` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -3215 +3215 @@
+					// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[WelcartPay] 2Chg connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:3284` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -3284 +3284 @@
+					// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[WelcartPay] 2Del connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:3405` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -3405 +3405 @@
+						// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 						usces_log( '[WelcartPay] 2Ref connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:3483` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -3483 +3483 @@
+						// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 						usces_log( '[WelcartPay] 11Search connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 XSS — `classes/paymentWelcart.class.php:3545` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -3545 +3545 @@
+					// FIX: esc_html( $response_data )   /* or esc_attr / wp_kses_post depending on context */
 					usces_log( '[WelcartPay] 11Delete connection NG : ' . print_r( $response_data, true ), 'acting_transaction.log' );
```

### 🔵 LFI — `classes/usceshop.class.php:1171` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -1171 +1171 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			$this->options['tax_mode']                     = isset( $_POST['tax_mode'] ) ? trim( $_POST['tax_mode'] ) : 'include';
```

### 🔵 HEADER_INJECTION — `extensions/DataListUpgrade/data_list_upgrade.php:294` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/extensions/DataListUpgrade/data_list_upgrade.php
+++ b/extensions/DataListUpgrade/data_list_upgrade.php
@@ -294 +294 @@
+		// FIX: strip CR/LF and sanitize before header( $ext )
 		header( 'Content-Disposition: attachment; filename=usces_member_list.' . $ext );
```

### 🔵 HEADER_INJECTION — `extensions/DataListUpgrade/data_list_upgrade.php:1467` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/extensions/DataListUpgrade/data_list_upgrade.php
+++ b/extensions/DataListUpgrade/data_list_upgrade.php
@@ -1467 +1467 @@
+		// FIX: strip CR/LF and sanitize before header( $ext )
 		header( 'Content-Disposition: attachment; filename=usces_product_list.' . $ext );
```

### 🔵 HEADER_INJECTION — `extensions/DataListUpgrade/data_list_upgrade.php:2555` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/extensions/DataListUpgrade/data_list_upgrade.php
+++ b/extensions/DataListUpgrade/data_list_upgrade.php
@@ -2555 +2555 @@
+		// FIX: strip CR/LF and sanitize before header( $ext )
 		header( 'Content-Disposition: attachment; filename=usces_order_list.' . $ext );
```

### 🔵 HEADER_INJECTION — `functions/datalist.php:317` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** 2 engines agree input reaches header, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/datalist.php
+++ b/functions/datalist.php
@@ -317 +317 @@
+	// FIX: strip CR/LF and sanitize before header( $ext )
 	header( "Content-Disposition: attachment; filename=usces_member_list.".$ext );
```

### 🔵 HEADER_INJECTION — `functions/datalist.php:1156` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/datalist.php
+++ b/functions/datalist.php
@@ -1156 +1156 @@
+	// FIX: strip CR/LF and sanitize before header( $ext )
 	header( "Content-Disposition: attachment; filename=usces_order_list.".$ext );
```

### 🔵 FILE_UPLOAD — `functions/define_function.php:129` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/define_function.php
+++ b/functions/define_function.php
@@ -129 +129 @@
+				// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 				if ( ! move_uploaded_file( $tmp_filename, $upload_folder . $new_filename ) ) {
```

### 🔵 XSS — `functions/item_post.php:1211` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches die/exit, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -1211 +1211 @@
+	// FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
 	die( $res );
```

### 🔵 OPTIONS_WRITE — `functions/item_post.php:2326` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2326 +2326 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( $field, $meta );
```

### 🔵 OPTIONS_WRITE — `functions/item_post.php:2362` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2362 +2362 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $field, $meta );
```

### 🔵 OPTIONS_WRITE — `functions/item_post.php:2368` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2368 +2368 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $field, $meta );
```

### 🔵 XSS — `functions/item_post.php:2685` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2685 +2685 @@
+			// FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
 			die( $res );
```

### 🔵 XSS — `functions/item_post.php:2696` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2696 +2696 @@
+			// FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
 			die( $res );
```

### ⚪ SQLI — `classes/paymentESCOTT.main.class.php:4519` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentESCOTT.main.class.php
+++ b/classes/paymentESCOTT.main.class.php
@@ -4519 +4519 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 		$order_id = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/paymentPaidy.class.php:1779` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaidy.class.php
+++ b/classes/paymentPaidy.class.php
@@ -1779 +1779 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 		$results = $wpdb->get_results( $query, ARRAY_A );
```

### ⚪ SQLI — `classes/paymentPaidy.class.php:1844` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaidy.class.php
+++ b/classes/paymentPaidy.class.php
@@ -1844 +1844 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 		$order_id = $wpdb->get_var( $query );
```

### ⚪ SSRF — `classes/paymentPayPalCP.class.php:2957` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -2957 +2957 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_request( $api_request_url . '/v2/checkout/orders/' . $resource_id, $params );
```

### ⚪ SSRF — `classes/paymentPayPalCP.class.php:3319` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -3319 +3319 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $api_request_url . '/v2/checkout/orders/' . $resource_id, $params );
```

### ⚪ SSRF — `classes/paymentPayPalCP.class.php:3363` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -3363 +3363 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $api_request_url . '/v2/checkout/orders/' . $resource_id . '/capture', $params );
```

### ⚪ SSRF — `classes/paymentPayPalCP.class.php:3414` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -3414 +3414 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_get( $api_request_url . '/v2/checkout/orders/' . $resource_id . '/authorize', $params );
```

### ⚪ SSRF — `classes/paymentPayPalCP.class.php:3498` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -3498 +3498 @@
+			// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 			$response = wp_remote_get( $api_request_url . '/v2/vault/payment-tokens/' . $payment_token_id, $params );
```

### ⚪ SSRF — `classes/paymentPayPalCP.class.php:3532` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -3532 +3532 @@
+		// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 		$response = wp_remote_request( $api_request_url . '/v2/vault/payment-tokens/' . $payment_token_id, $params );
```

### ⚪ XSS — `classes/paymentPayPalCP.class.php:5471` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5471 +5471 @@
+					// FIX: esc_html( $contracted_year )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="0"' . selected( $contracted_year, 0, false ) . '></option>';
```

### ⚪ XSS — `classes/paymentPayPalCP.class.php:5477` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5477 +5477 @@
+					// FIX: esc_html( $contracted_month )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="0"' . selected( $contracted_month, 0, false ) . '></option>';
```

### ⚪ XSS — `classes/paymentPayPalCP.class.php:5483` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5483 +5483 @@
+					// FIX: esc_html( $contracted_day )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="0"' . selected( $contracted_day, 0, false ) . '></option>';
```

### ⚪ XSS — `classes/paymentPayPalCP.class.php:5495` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5495 +5495 @@
+					// FIX: esc_html( $charged_year )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="0"' . selected( $charged_year, 0, false ) . '></option>';
```

### ⚪ XSS — `classes/paymentPayPalCP.class.php:5500` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5500 +5500 @@
+					// FIX: esc_html( $charged_month )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="0"' . selected( $charged_month, 0, false ) . '></option>';
```

### ⚪ XSS — `classes/paymentPayPalCP.class.php:5506` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5506 +5506 @@
+					// FIX: esc_html( $charged_day )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="0"' . selected( $charged_day, 0, false ) . '></option>';
```

### ⚪ SQLI — `classes/paymentPayPalCP.class.php:6692` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -6692 +6692 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $reg_id )   /* never interpolate raw */
 		$reg_id = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/paymentPayPalCP.class.php:6770` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -6770 +6770 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $member_id )   /* never interpolate raw */
 		$member_id = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/paymentPaygent.class.php:5734` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -5734 +5734 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 		$results = $wpdb->get_results( $query, ARRAY_A );
```

### ⚪ SQLI — `classes/paymentPaygent.class.php:7935` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -7935 +7935 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 		$order_id = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/paymentZeus.class.php:7806` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -7806 +7806 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 		$order_id = $wpdb->get_var( $query );
```

### ⚪ HEADER_INJECTION — `classes/usceshop.class.php:2183` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -2183 +2183 @@
+			// FIX: strip CR/LF and sanitize before header( $res )
 			$res = setcookie( $key, $value, $cookie_options );
```

### ⚪ HEADER_INJECTION — `classes/usceshop.class.php:2185` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -2185 +2185 @@
+			// FIX: strip CR/LF and sanitize before header( $res )
 			$res = setcookie( $key, $value, $timeout, USCES_COOKIEPATH, $domain, true, true );
```

### ⚪ DESERIALIZE — `classes/usceshop.class.php:2203` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -2203 +2203 @@
+			// FIX: json_decode($res) OR unserialize($res, ['allowed_classes' => false])
 			$res = @unserialize( $value );
```

### ⚪ SQLI — `classes/usceshop.class.php:2213` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -2213 +2213 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res        = $wpdb->get_results( $query, ARRAY_A );
```

### ⚪ SQLI — `classes/usceshop.class.php:2223` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -2223 +2223 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res   = $wpdb->get_var( $query );
```

### ⚪ RCE — `classes/usceshop.class.php:3332` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3332 +3332 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $action ) + allowlist
 				extract( $action );
```

### ⚪ RCE — `classes/usceshop.class.php:3338` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3338 +3338 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( array( $this, $function ) );
```

### ⚪ RCE — `classes/usceshop.class.php:3340` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3340 +3340 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( $function );
```

### ⚪ RCE — `classes/usceshop.class.php:3347` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3347 +3347 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( array( $this, $function ) );
```

### ⚪ RCE — `classes/usceshop.class.php:3349` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3349 +3349 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( $function );
```

### ⚪ RCE — `classes/usceshop.class.php:3359` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3359 +3359 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( array( $this, $function ) );
```

### ⚪ RCE — `classes/usceshop.class.php:3361` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3361 +3361 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( $function );
```

### ⚪ RCE — `classes/usceshop.class.php:3368` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3368 +3368 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( array( $this, $function ) );
```

### ⚪ RCE — `classes/usceshop.class.php:3370` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3370 +3370 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( $function );
```

### ⚪ RCE — `classes/usceshop.class.php:3380` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3380 +3380 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( array( $this, $function ) );
```

### ⚪ RCE — `classes/usceshop.class.php:3382` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3382 +3382 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( $function );
```

### ⚪ RCE — `classes/usceshop.class.php:3389` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3389 +3389 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( array( $this, $function ) );
```

### ⚪ RCE — `classes/usceshop.class.php:3391` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -3391 +3391 @@
+									// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $res ) + allowlist
 									$res = call_user_func( $function );
```

### ⚪ SQLI — `classes/usceshop.class.php:4390` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -4390 +4390 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res = $wpdb->query( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:5166` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -5166 +5166 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $id )   /* never interpolate raw */
 		$id                = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:7089` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -7089 +7089 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
 		$ids   = $wpdb->get_col( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:7612` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -7612 +7612 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $id )   /* never interpolate raw */
 		$id    = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:7649` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -7649 +7649 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
 			$ids = $wpdb->get_col( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:7666` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -7666 +7666 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
 		$ids   = $wpdb->get_col( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:7812` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -7812 +7812 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 			$res                   = $wpdb->query( $mquery );
```

### ⚪ HEADER_INJECTION — `classes/usceshop.class.php:7818` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -7818 +7818 @@
+			// FIX: strip CR/LF and sanitize before header( $acting_opts['send_url_edy'] )
 			header( 'location: ' . $acting_opts['send_url_edy'] . '?acting=telecom_edy' . $post_query );
```

### ⚪ HEADER_INJECTION — `classes/usceshop.class.php:7936` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -7936 +7936 @@
+					// FIX: strip CR/LF and sanitize before header( $acting_opts['send_url_conv'] )
 					header( 'location: ' . $acting_opts['send_url_conv'] . '?acting=digitalcheck_conv' . $post_query );
```

### ⚪ HEADER_INJECTION — `classes/usceshop.class.php:7952` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -7952 +7952 @@
+				// FIX: strip CR/LF and sanitize before header( $acting_opts['send_url_conv'] )
 				header( 'location: ' . $acting_opts['send_url_conv'] . '?acting=digitalcheck_conv' . $post_query );
```

### ⚪ SQLI — `classes/usceshop.class.php:8789` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -8789 +8789 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
 		$ids = $wpdb->get_col( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:8813` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -8813 +8813 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $id )   /* never interpolate raw */
 		$id    = $wpdb->get_var(
```

### ⚪ SQLI — `classes/usceshop.class.php:8900` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -8900 +8900 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res   = $wpdb->get_row( $query, ARRAY_A );
```

### ⚪ SQLI — `classes/usceshop.class.php:8928` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -8928 +8928 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res   = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:8956` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -8956 +8956 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res   = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:9000` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9000 +9000 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 			$res = $wpdb->get_row( $query, ARRAY_A );
```

### ⚪ SQLI — `classes/usceshop.class.php:9041` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9041 +9041 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res        = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:9110` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9110 +9110 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res = $wpdb->get_var(
```

### ⚪ SQLI — `classes/usceshop.class.php:9341` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9341 +9341 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 		$order_id = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:9349` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9349 +9349 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res                   = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:9357` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9357 +9357 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res                   = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:9381` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9381 +9381 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res        = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:9407` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9407 +9407 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res        = $wpdb->query( $query );
```

### ⚪ DESERIALIZE — `classes/usceshop.class.php:9418` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9418 +9418 @@
+				// FIX: json_decode($_SESSION['usces_member']) OR unserialize($_SESSION['usces_member'], ['allowed_classes' => false])
 				$_SESSION['usces_member']['custom_member'][ $key ] = maybe_unserialize( $this->get_member_meta_value( $csmb_key, $member_id ) );
```

### ⚪ SQLI — `classes/usceshop.class.php:9476` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9476 +9476 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res        = $wpdb->query( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:9493` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9493 +9493 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res   = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:9519` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9519 +9519 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res        = $wpdb->get_var( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:9527` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9527 +9527 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res        = $wpdb->query( $query );
```

### ⚪ SQLI — `classes/usceshop.class.php:9535` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9535 +9535 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res        = $wpdb->get_results( $query, ARRAY_A );
```

### ⚪ SQLI — `classes/usceshop.class.php:9546` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9546 +9546 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res        = $wpdb->get_results( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/function.php:141` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -141 +141 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:345` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -345 +345 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res                  = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:462` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -462 +462 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res[0] )   /* never interpolate raw */
 	$res[0] = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:544` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -544 +544 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:547` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -547 +547 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:590` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -590 +590 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res[0] )   /* never interpolate raw */
 	$res[0] = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:663` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -663 +663 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_data )   /* never interpolate raw */
 		$order_data = $wpdb->get_row( $query, OBJECT );
```

### ⚪ SQLI — `functions/function.php:677` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -677 +677 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:686` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -686 +686 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:728` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -728 +728 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:763` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -763 +763 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $order_cart )   /* never interpolate raw */
 	$order_cart       = $wpdb->get_var( $query );
```

### ⚪ SQLI — `functions/function.php:794` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -794 +794 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:809` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -809 +809 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:834` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -834 +834 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:850` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -850 +850 @@
+					// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 					$wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:887` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -887 +887 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:900` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -900 +900 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:908` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -908 +908 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $cat_ids )   /* never interpolate raw */
 		$cat_ids = $wpdb->get_col( $query );
```

### ⚪ SQLI — `functions/function.php:911` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -911 +911 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 		$wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:926` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -926 +926 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $cart )   /* never interpolate raw */
 	$cart  = $wpdb->get_row( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/function.php:937` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -937 +937 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $cart )   /* never interpolate raw */
 	$cart  = $wpdb->get_results( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/function.php:942` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -942 +942 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 		$results             = $wpdb->get_results( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/function.php:973` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -973 +973 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->get_var( $query );
```

### ⚪ SQLI — `functions/function.php:983` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -983 +983 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:1006` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1006 +1006 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $old_orderdata )   /* never interpolate raw */
 	$old_orderdata = $wpdb->get_row( $query );
```

### ⚪ SQLI — `functions/function.php:1047` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1047 +1047 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $new_orderdata )   /* never interpolate raw */
 		$new_orderdata = $wpdb->get_row( $query );
```

### ⚪ SQLI — `functions/function.php:1244` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1244 +1244 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $varres )   /* never interpolate raw */
 		$varres = $wpdb->get_var( $query );
```

### ⚪ SQLI — `functions/function.php:1295` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1295 +1295 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $new_orderdata )   /* never interpolate raw */
 	$new_orderdata = $wpdb->get_row( $query );
```

### ⚪ SQLI — `functions/function.php:1366` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1366 +1366 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_res )   /* never interpolate raw */
 		$order_res     = $wpdb->get_row( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/function.php:1394` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1394 +1394 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:1430` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1430 +1430 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_res )   /* never interpolate raw */
 		$order_res     = $wpdb->get_row( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/function.php:1668` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1668 +1668 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $order_res )   /* never interpolate raw */
 		$order_res = $wpdb->get_row( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/function.php:1680` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1680 +1680 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:1719` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1719 +1719 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:1750` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -1750 +1750 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 		$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:2114` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -2114 +2114 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $order_id )   /* never interpolate raw */
 	$order_id        = $wpdb->get_var( $query );
```

### ⚪ SQLI — `functions/function.php:2235` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -2235 +2235 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res        = $wpdb->get_row( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/function.php:2259` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -2259 +2259 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:2267` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -2267 +2267 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res        = $wpdb->query( $query );
```

### ⚪ DESERIALIZE — `functions/function.php:3246` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -3246 +3246 @@
+						// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 						$value = maybe_unserialize( $value );
```

### ⚪ SQLI — `functions/function.php:3518` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -3518 +3518 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res       = $wpdb->get_var( $query );
```

### ⚪ SQLI — `functions/function.php:3526` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -3526 +3526 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:3534` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -3534 +3534 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res       = $wpdb->get_var( $query );
```

### ⚪ SQLI — `functions/function.php:3819` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -3819 +3819 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 	$wpdb->query( $query );
```

### ⚪ DESERIALIZE — `functions/function.php:4033` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4033 +4033 @@
+			// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 			$value       = maybe_unserialize( $value );
```

### ⚪ DESERIALIZE — `functions/function.php:4075` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4075 +4075 @@
+			// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 			$value   = maybe_unserialize( $value );
```

### ⚪ DESERIALIZE — `functions/function.php:4102` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4102 +4102 @@
+				// FIX: json_decode($value_arr) OR unserialize($value_arr, ['allowed_classes' => false])
 				$value_arr = maybe_unserialize( $value );
```

### ⚪ DESERIALIZE — `functions/function.php:4124` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4124 +4124 @@
+			// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 			$value   = maybe_unserialize( $value );
```

### ⚪ DESERIALIZE — `functions/function.php:4157` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4157 +4157 @@
+			// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 			$value   = maybe_unserialize( $value );
```

### ⚪ SQLI — `functions/function.php:4208` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4208 +4208 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:4226` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4226 +4226 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res1 )   /* never interpolate raw */
 	$res1 = $wpdb->get_var( $query );
```

### ⚪ SQLI — `functions/function.php:4234` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4234 +4234 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res2 )   /* never interpolate raw */
 		$res2 = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:4240` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4240 +4240 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $res2 )   /* never interpolate raw */
 		$res2 = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:4271` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4271 +4271 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res = $wpdb->get_results( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/function.php:4289` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4289 +4289 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:4319` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4319 +4319 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res = $wpdb->get_var( $query );
```

### ⚪ SQLI — `functions/function.php:4333` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4333 +4333 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res  = $wpdb->get_row( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/function.php:4348` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4348 +4348 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $cart_id )   /* never interpolate raw */
 	$cart_id = $wpdb->get_var( $query );
```

### ⚪ SQLI — `functions/function.php:4354` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4354 +4354 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $post_id )   /* never interpolate raw */
 	$post_id = $wpdb->get_var( $query );
```

### ⚪ SQLI — `functions/function.php:4369` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4369 +4369 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:4601` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4601 +4601 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:4610` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4610 +4610 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:4619` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4619 +4619 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->get_col( $query );
```

### ⚪ SQLI — `functions/function.php:4629` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4629 +4629 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:4640` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4640 +4640 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->query( $query );
```

### ⚪ SQLI — `functions/function.php:4651` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4651 +4651 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res   = $wpdb->query( $query );
```

### ⚪ XSS — `functions/hoock_func.php:154` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -154 +154 @@
+			// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 			die( '<SDBKDATA>STATUS=' . $status . '</SDBKDATA>' );
```

### ⚪ XSS — `functions/hoock_func.php:188` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -188 +188 @@
+			// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 			die( '<SDBKDATA>STATUS=' . $status . '</SDBKDATA>' );
```

### ⚪ XSS — `functions/hoock_func.php:222` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -222 +222 @@
+			// FIX: esc_html( $status )   /* or esc_attr / wp_kses_post depending on context */
 			die( '<SDBKDATA>STATUS=' . $status . '</SDBKDATA>' );
```

### ⚪ HEADER_INJECTION — `functions/hoock_func.php:733` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -733 +733 @@
+				// FIX: strip CR/LF and sanitize before header( $delim )
 				header( 'location: ' . USCES_CART_URL . $delim . 'acting=digitalcheck_conv&acting_return=1&SID=' . $sid );
```

### ⚪ XSS — `functions/hoock_func.php:740` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -740 +740 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		usces_log( 'mizuho card : ' . print_r( wp_unslash( $_GET ), true ), 'acting_transaction.log' );
```

### ⚪ XSS — `functions/hoock_func.php:757` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -757 +757 @@
+			// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 			usces_log( 'mizuho card : ' . print_r( wp_unslash( $_GET ), true ), 'acting_transaction.log' );
```

### ⚪ XSS — `functions/item_post.php:311` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -311 +311 @@
+				// FIX: esc_html( $sku )   /* or esc_attr / wp_kses_post depending on context */
 				echo _list_item_sku_meta_row( $sku );
```

### ⚪ XSS — `functions/item_post.php:366` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -366 +366 @@
+				// FIX: esc_html( $sku )   /* or esc_attr / wp_kses_post depending on context */
 				</td><?php echo apply_filters( 'usces_filter_sku_meta_field1', '', $sku ); ?>
```

### ⚪ XSS — `functions/item_post.php:374` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -374 +374 @@
+				// FIX: esc_html( $default_field )   /* or esc_attr / wp_kses_post depending on context */
 				echo apply_filters( 'usces_filter_sku_meta_row_advance', $default_field, $sku );
```

### ⚪ XSS — `functions/item_post.php:381` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -381 +381 @@
+				// FIX: esc_html( $sku )   /* or esc_attr / wp_kses_post depending on context */
 				</td><?php echo apply_filters( 'usces_filter_sku_meta_field2', '', $sku ); ?>
```

### ⚪ XSS — `functions/item_post.php:383` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -383 +383 @@
+			// FIX: esc_html( $sku )   /* or esc_attr / wp_kses_post depending on context */
 			<?php echo apply_filters( 'usces_filter_sku_meta_row', '', $sku ); ?>
```

### ⚪ SQLI — `functions/item_post.php:492` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -492 +492 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res = $wpdb->get_row(
```

### ⚪ SQLI — `functions/item_post.php:1252` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -1252 +1252 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $value )   /* never interpolate raw */
 	$value        = $wpdb->get_row( $query, ARRAY_A );
```

### ⚪ SQLI — `functions/item_post.php:1352` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -1352 +1352 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $res )   /* never interpolate raw */
 	$res     = $wpdb->query( $query );
```

### ⚪ DESERIALIZE — `functions/item_post.php:2181` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2181 +2181 @@
+		// FIX: json_decode($meta) OR unserialize($meta, ['allowed_classes' => false])
 		$meta = unserialize( $fields );
```

### ⚪ XSS — `functions/item_post.php:2244` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2244 +2244 @@
+	// FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
 	die( $res );
```

### ⚪ XSS — `functions/item_post.php:2601` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -2601 +2601 @@
+	// FIX: esc_html( $res )   /* or esc_attr / wp_kses_post depending on context */
 	die( $res );
```

### ⚪ XSS — `functions/system_post.php:224` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -224 +224 @@
+				// FIX: esc_html( $value )   /* or esc_attr / wp_kses_post depending on context */
 				echo _payment_list_row( $value );
```

### ⚪ LFI — `includes/importer/csv-importer-class.php:1090` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/importer/csv-importer-class.php
+++ b/includes/importer/csv-importer-class.php
@@ -1090 +1090 @@
+		// FIX: use an allowlist; validate_file($handle) and restrict to a known base dir
 		$handle = fopen( $file, 'r' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/paymentZeus.class.php:219` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:zeus_3dsecure_enrol`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler zeus_3dsecure_enrol() writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['acting_zeus_card'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/default_filters.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:usces_admin_ajax`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax usces_admin_ajax() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/dataList.class.php:290` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/itemList.class.php:370` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/memberList.class.php:560` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/orderList.class.php:519` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `classes/orderList2.class.php:820` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:none
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $query reaches an unprepared query from REST-PARAM in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `classes/usceshop.class.php:2326` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=usces_cart_number)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `classes/paymentPaygent.class.php:5268` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `classes/paymentPaygent.class.php:5271` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `classes/paymentPaygent.class.php:5274` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `classes/paymentPaygent.class.php:5277` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/fpdf/fpdf.php:993` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in Output (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/paymentEpsilon.class.php:867` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in acting_processing (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/paymentWelcart.class.php:6641` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in atodene_upload (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/rateLimiter.class.php:45` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in checkBlockIP (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/rateLimiter.class.php:84` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in saveLoginFailed (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `classes/rateLimiter.class.php:130` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in clear_login_failed (reach=?) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `classes/paymentWelcart.class.php:6923` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=atodene_propriety, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/product/wel-item-images.php:736` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_wp_attachment_image_alt, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 SSRF — `classes/paymentPayPalCP.class.php:2574` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** axis ssrf: RAW-BODY reaches an unvalidated wp_remote_* (no validation) from RAW-BODY in acting_processing, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `classes/paymentZeus.class.php:7109` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `SQL write (non-$wpdb handle)`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler zeus_3dsecure_enrol is [PUBLIC | HIGH] with guard=acting_zeus_card and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `functions/filters.php:2661` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wel_credit_security_unlock is [ANY-LOGGED-IN? | HIGH] with guard=credit_security_unlock and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `classes/paymentPaidy.class.php:741` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaidy.class.php
+++ b/classes/paymentPaidy.class.php
@@ -741 +741 @@
+		// FIX: use an allowlist; validate_file($post_json) and restrict to a known base dir
 		$post_json = file_get_contents( 'php://input' );
```

### ⚫ LFI — `classes/paymentSBPS.class.php:1499` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -1499 +1499 @@
+			// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 			$post_data    = file_get_contents( 'php://input' );
```

### ⚫ LFI — `classes/paymentZeus.class.php:7241` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -7241 +7241 @@
+		// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 		$request_body = file_get_contents( 'php://input' );
```

### ⚫ SSRF — `classes/paymentPayPalCP.class.php:4423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -4423 +4423 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response      = wp_remote_get( $api_request_url . '/v2/payments/authorizations/' . $trans_id . '/capture', $params );
```

### ⚫ SSRF — `classes/paymentPayPalCP.class.php:4527` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -4527 +4527 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get( $api_request_url . '/v2/payments/authorizations/' . $trans_id . '/void', $params );
```

### ⚫ SSRF — `classes/paymentPayPalCP.class.php:4617` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -4617 +4617 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response                        = wp_remote_get( $api_request_url . '/v2/payments/captures/' . $trans_id . '/refund', $params );
```

### ⚫ XSS — `includes/member_edit_form.php:305` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/member_edit_form.php
+++ b/includes/member_edit_form.php
@@ -305 +305 @@
+// FIX: esc_html( $umhs['usedpoint'] )   /* or esc_attr / wp_kses_post depending on context */
 <td class="rightnum"><?php echo number_format( $umhs['usedpoint'] ); ?></td>
```

### ⚫ XSS — `includes/member_edit_form.php:313` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/member_edit_form.php
+++ b/includes/member_edit_form.php
@@ -313 +313 @@
+// FIX: esc_html( $umhs['usedpoint'] )   /* or esc_attr / wp_kses_post depending on context */
 <td class="rightnum"><?php echo number_format( $umhs['usedpoint'] ); ?></td>
```

### ⚫ XSS — `includes/member_edit_form.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/member_edit_form.php
+++ b/includes/member_edit_form.php
@@ -389 +389 @@
+// FIX: esc_html( $cart_row['quantity'] )   /* or esc_attr / wp_kses_post depending on context */
 <td class="rightnum"><?php echo number_format( $cart_row['quantity'] ); ?></td>
```

### ⚫ OPEN_REDIRECT — `classes/usceshop.class.php:2132` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -2132 +2132 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $home, home_url() ) )
 wp_redirect( 'http://' . $home );
```

### ⚫ SSRF — `pdf/tcpdf/include/tcpdf_static.php:1813` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `curl_setopt_url`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SSRF candidate via dataflow [interprocedural (param $url)]: taint reaches curl_setopt_url

**Suggested fix (diff):**

```diff
--- a/pdf/tcpdf/include/tcpdf_static.php
+++ b/pdf/tcpdf/include/tcpdf_static.php
@@ -1813 +1813 @@
+// FIX: wp_http_validate_url( $crs ) + host allowlist before the request
 curl_setopt($crs, CURLOPT_URL, $url);
```

### ⚫ OPEN_REDIRECT — `classes/paymentZeus.class.php:4992` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -4992 +4992 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $result_data, home_url() ) )
 					wp_redirect( add_query_arg( $result_data, USCES_CART_URL ) );
```

### ⚫ FILE_DELETE — `includes/importer/csv-importer-class.php:238` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/importer/csv-importer-class.php
+++ b/includes/importer/csv-importer-class.php
@@ -238 +238 @@
+					// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 					wp_delete_file( $file );
```

### ⚫ XSS — `functions/hoock_func.php:766` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -766 +766 @@
+		// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 		usces_log( 'mizuho conv : ' . print_r( $_GET, true ), 'acting_transaction.log' );
```

### ⚫ XSS — `functions/hoock_func.php:817` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -817 +817 @@
+				// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 				usces_log( 'mizuho conv : ' . print_r( wp_unslash( $_GET ), true ), 'acting_transaction.log' );
```

### ⚫ XSS — `functions/hoock_func.php:829` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -829 +829 @@
+			// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 			usces_log( 'mizuho conv : ' . print_r( wp_unslash( $_GET ), true ), 'acting_transaction.log' );
```

### ⚫ HEADER_INJECTION — `functions/hoock_func.php:832` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/functions/hoock_func.php
+++ b/functions/hoock_func.php
@@ -832 +832 @@
+			// FIX: strip CR/LF and sanitize before header( $delim )
 			header( 'location: ' . USCES_CART_URL . $delim . 'acting=mizuho_conv&acting_return=1&stran=' . $stran . '&mbtran=' . $mbtran . '&bktrans=' . wp_unslash( $_GET['bktrans'] ) . '&tranid=' . $tranid . '&rsltcd=' . $rsltcd );
```

### ⚫ FILE_DELETE — `includes/importer/csv-importer-class.php:916` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/importer/csv-importer-class.php
+++ b/includes/importer/csv-importer-class.php
@@ -916 +916 @@
+						// FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
 						wp_delete_file( $file );
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:1491` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -1491 +1491 @@
+			// FIX: esc_html( $tracking_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" id="paypal_tracking_id" name="paypal_tracking_id" value="<?php echo esc_attr( $tracking_id ); ?>" />
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:1493` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -1493 +1493 @@
+			// FIX: esc_html( $payment_token_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" id="paypal_payment_token_id " name="paypal_payment_token_id" value="<?php echo esc_attr( $payment_token_id ); ?>" />
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:1977` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -1977 +1977 @@
+			// FIX: esc_html( $billing )   /* or esc_attr / wp_kses_post depending on context */
 			params.append( "billing", "<?php echo esc_html( $billing ); ?>" );
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:3973` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -3973 +3973 @@
+								// FIX: esc_html( $tracking_id )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="hidden" id="paypal_tracking_id" name="paypal_tracking_id" value="<?php echo esc_attr( $tracking_id ); ?>" />
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:3975` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -3975 +3975 @@
+								// FIX: esc_html( $payment_token_id )   /* or esc_attr / wp_kses_post depending on context */
 								<input type="hidden" id="paypal_payment_token_id " name="paypal_payment_token_id" value="<?php echo esc_attr( $payment_token_id ); ?>" />
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5059` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5059 +5059 @@
+				// FIX: esc_html( $tracking_id )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="button" class="button settlement-information" id="settlement-information-' . esc_attr( $tracking_id ) . '" data-tracking_id="' . esc_attr( $tracking_id ) . '" data-num="1" value="' . esc_html__( 'Settlement info', 'usces' ) . '">';
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5091` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5091 +5091 @@
+	// FIX: esc_html( $acting )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" id="acting" value="<?php echo esc_attr( $acting ); ?>">
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5093` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5093 +5093 @@
+	// FIX: esc_html( $reg_id )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" id="reg_id" value="<?php echo esc_attr( $reg_id ); ?>">
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5156 +5156 @@
+			// FIX: esc_html( $payment_token_id )   /* or esc_attr / wp_kses_post depending on context */
 			<td class="label"><input type="hidden" name="paypal_payment_token_id" value="<?php echo esc_attr( $payment_token_id ); ?>" /></td>
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5456` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5456 +5456 @@
+				// FIX: esc_html( $member_id )   /* or esc_attr / wp_kses_post depending on context */
 				<td><?php echo esc_html( $member_id ); ?></td>
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5462` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5462 +5462 @@
+				// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 				<td><?php echo esc_html( $order_id ); ?></td>
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5474` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5474 +5474 @@
+						// FIX: esc_html( $year )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . esc_html( $year ) . '"' . selected( $contracted_year, $year, false ) . '>' . esc_html( $year ) . '</option>';
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5480` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5480 +5480 @@
+						// FIX: esc_html( $month )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . esc_html( $month ) . '"' . selected( $contracted_month, $month, false ) . '>' . esc_html( $month ) . '</option>';
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5486` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5486 +5486 @@
+						// FIX: esc_html( $day )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . esc_html( $day ) . '"' . selected( $contracted_day, $day, false ) . '>' . esc_html( $day ) . '</option>';
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5496` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5496 +5496 @@
+					// FIX: esc_html( $this_year )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="' . esc_html( $this_year ) . '"' . selected( $charged_year, $this_year, false ) . '>' . esc_html( $this_year ) . '</option>';
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5498` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5498 +5498 @@
+					// FIX: esc_html( $next_year )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="' . esc_html( $next_year ) . '"' . selected( $charged_year, $next_year, false ) . '>' . esc_html( $next_year ) . '</option>';
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5503` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5503 +5503 @@
+						// FIX: esc_html( $month )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . esc_html( $month ) . '"' . selected( $charged_month, $month, false ) . '>' . esc_html( $month ) . '</option>';
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5509` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5509 +5509 @@
+						// FIX: esc_html( $day )   /* or esc_attr / wp_kses_post depending on context */
 						echo '<option value="' . esc_html( $day ) . '"' . selected( $charged_day, $day, false ) . '>' . esc_html( $day ) . '</option>';
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5600` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5600 +5600 @@
+		// FIX: esc_html( $amount )   /* or esc_attr / wp_kses_post depending on context */
 		<td class="amount"><?php echo esc_html( $amount ); ?></td>
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5603` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5603 +5603 @@
+			// FIX: esc_html( $tracking_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="button" class="button settlement-information" data-tracking_id="<?php echo esc_attr( $tracking_id ); ?>" data-num="<?php echo esc_attr( $num ); ?>" value="<?php esc_attr_e( 'Settlement info', 'usces' ); ?>">
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5614` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5614 +5614 @@
+// FIX: esc_html( $member_id )   /* or esc_attr / wp_kses_post depending on context */
 <input name="member_id" type="hidden" id="member_id" value="<?php echo esc_attr( $member_id ); ?>" />
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5615` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5615 +5615 @@
+// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 <input name="order_id" type="hidden" id="order_id" value="<?php echo esc_attr( $order_id ); ?>" />
```

### ⚫ XSS — `classes/paymentPayPalCP.class.php:5616` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -5616 +5616 @@
+// FIX: esc_html( $con_id )   /* or esc_attr / wp_kses_post depending on context */
 <input name="con_id" type="hidden" id="con_id" value="<?php echo esc_attr( $con_id ); ?>" />
```

### ⚫ SQLI — `classes/paymentPayPalCP.class.php:6336` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -6336 +6336 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $amount )   /* never interpolate raw */
 		$amount = $wpdb->get_var( $wpdb->prepare( "SELECT `con_order_price` FROM {$wpdb->prefix}usces_continuation WHERE `con_id` = %d", $con_id ) );
```

### ⚫ SQLI — `classes/paymentPayPalCP.class.php:6756` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPayPalCP.class.php
+++ b/classes/paymentPayPalCP.class.php
@@ -6756 +6756 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $amount )   /* never interpolate raw */
 		$amount = $wpdb->get_var( $wpdb->prepare( "SELECT ( `order_item_total_price` - `order_usedpoint` + `order_discount` + `order_shipping_charge` + `order_cod_fee` + `order_tax` ) AS `total_price` FROM {$wpdb->prefix}usces_order WHERE `ID` = %d", $order_id ) );
```

### ⚫ XSS — `classes/paymentPaygent.class.php:2129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -2129 +2129 @@
+				// FIX: esc_html( $hc )   /* or esc_attr / wp_kses_post depending on context */
 				<td><input name="hc" type="text" id="hc_paygent" value="<?php echo esc_attr( $hc ); ?>" class="regular-text" /></td>
```

### ⚫ XSS — `classes/paymentPaygent.class.php:3652` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -3652 +3652 @@
+					// FIX: esc_html( $trading_id )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="button" class="button settlement-information" id="settlement-information-' . esc_html( $trading_id ) . '" data-trading_id="' . esc_attr( $trading_id ) . '" data-num="1" value="' . esc_attr__( 'Settlement info', 'usces' ) . '">';
```

### ⚫ XSS — `classes/paymentPaygent.class.php:3679` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -3679 +3679 @@
+	// FIX: esc_html( $payment['settlement'] )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" id="acting" value="<?php echo esc_attr( $payment['settlement'] ); ?>">
```

### ⚫ XSS — `classes/paymentPaygent.class.php:5686` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -5686 +5686 @@
+			// FIX: esc_html( $name1 )   /* or esc_attr / wp_kses_post depending on context */
 			"name1": "<?php echo esc_js( $name1 ); ?>",
```

### ⚫ XSS — `classes/paymentPaygent.class.php:6944` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -6944 +6944 @@
+// FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="edit_pagenav"><a href="<?php echo esc_url( $_SERVER['HTTP_REFERER'] ); ?>" class="back-list"><span class="dashicons dashicons-list-view"></span><?php esc_html_e( 'Back to the continue members list', 'dlseller' ); ?></a></div>
```

### ⚫ XSS — `classes/paymentPaygent.class.php:6955` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -6955 +6955 @@
+				// FIX: esc_html( $member_id )   /* or esc_attr / wp_kses_post depending on context */
 				<td><?php echo esc_html( $member_id ); ?></td>
```

### ⚫ XSS — `classes/paymentPaygent.class.php:6961` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -6961 +6961 @@
+				// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 				<td><?php echo esc_html( $order_id ); ?></td>
```

### ⚫ XSS — `classes/paymentPaygent.class.php:7140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -7140 +7140 @@
+		// FIX: esc_html( $trading_id )   /* or esc_attr / wp_kses_post depending on context */
 		<td><?php echo esc_html( $trading_id ); ?></td>
```

### ⚫ XSS — `classes/paymentPaygent.class.php:7144` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -7144 +7144 @@
+			// FIX: esc_html( $trading_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="button" class="button settlement-information" id="settlement-information-<?php echo esc_attr( $trading_id ); ?>" data-trading_id="<?php echo esc_attr( $trading_id ); ?>" data-num="<?php echo esc_attr( $num ); ?>" value="<?php esc_attr_e( 'Settlement info', 'usces' ); ?>">
```

### ⚫ XSS — `classes/paymentPaygent.class.php:7155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -7155 +7155 @@
+// FIX: esc_html( $member_id )   /* or esc_attr / wp_kses_post depending on context */
 <input name="member_id" type="hidden" id="member_id" value="<?php echo esc_attr( $member_id ); ?>" />
```

### ⚫ XSS — `classes/paymentPaygent.class.php:7156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentPaygent.class.php
+++ b/classes/paymentPaygent.class.php
@@ -7156 +7156 @@
+// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 <input name="order_id" type="hidden" id="order_id" value="<?php echo esc_attr( $order_id ); ?>" />
```

### ⚫ XSS — `classes/paymentSBPS.class.php:2745` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -2745 +2745 @@
+					// FIX: esc_html( $tracking_id )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="button" class="button settlement-information" id="settlement-information-' . esc_attr( $tracking_id ) . '" data-tracking_id="' . esc_attr( $tracking_id ) . '" data-num="1" value="' . esc_html__( 'Settlement info', 'usces' ) . '">';
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4151 +4151 @@
+				// FIX: esc_html( $member_id )   /* or esc_attr / wp_kses_post depending on context */
 				<td><?php echo esc_html( $member_id ); ?></td>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4157 +4157 @@
+				// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 				<td><?php echo esc_html( $order_id ); ?></td>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4167 +4167 @@
+						// FIX: esc_html( $year )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $year + $i ); ?>"<?php selected( (int) $contracted_year, ( (int) $year + $i ) ); ?>><?php echo esc_html( (int) $year + $i ); ?></option>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4172 +4172 @@
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php printf( '%02d', $i ); ?>"<?php selected( (int) $contracted_month, $i ); ?>><?php printf( '%2d', $i ); ?></option>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4177` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4177 +4177 @@
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php printf( '%02d', $i ); ?>"<?php selected( (int) $contracted_day, $i ); ?>><?php printf( '%2d', $i ); ?></option>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4185` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4185 +4185 @@
+						// FIX: esc_html( $year )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $year ); ?>"<?php selected( (int) $charged_year, (int) $year ); ?>><?php echo esc_html( $year ); ?></option>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4186` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4186 +4186 @@
+						// FIX: esc_html( $year )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php echo esc_attr( $year + 1 ); ?>"<?php selected( (int) $charged_year, ( (int) $year + 1 ) ); ?>><?php echo esc_html( (int) $year + 1 ); ?></option>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4190` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4190 +4190 @@
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php printf( '%02d', $i ); ?>"<?php selected( (int) $charged_month, $i ); ?>><?php printf( '%2d', $i ); ?></option>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4195 +4195 @@
+						// FIX: esc_html( $i )   /* or esc_attr / wp_kses_post depending on context */
 						<option value="<?php printf( '%02d', $i ); ?>"<?php selected( (int) $charged_day, $i ); ?>><?php printf( '%2d', $i ); ?></option>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4277 +4277 @@
+		// FIX: esc_html( $num )   /* or esc_attr / wp_kses_post depending on context */
 		<td><span id="settlement-tracking_id-<?php echo esc_attr( $num ); ?>"><?php echo esc_html( $tracking_id ); ?></span></td>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4278` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4278 +4278 @@
+		// FIX: esc_html( $num )   /* or esc_attr / wp_kses_post depending on context */
 		<td class="amount"><span id="settlement-amount-<?php echo esc_attr( $num ); ?>"><?php echo esc_html( $amount ); ?></span></td>
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4285 +4285 @@
+			// FIX: esc_html( $tracking_id )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="button" class="button settlement-information" id="settlement-information-<?php echo esc_attr( $tracking_id ); ?>" data-tracking_id="<?php echo esc_attr( $tracking_id ); ?>" data-num="<?php echo esc_attr( $num ); ?>" value="<?php esc_attr_e( 'Settlement info', 'usces' ); ?>">
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4296 +4296 @@
+// FIX: esc_html( $member_id )   /* or esc_attr / wp_kses_post depending on context */
 <input name="member_id" type="hidden" id="member_id" value="<?php echo esc_attr( $member_id ); ?>" />
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4297` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4297 +4297 @@
+// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 <input name="order_id" type="hidden" id="order_id" value="<?php echo esc_attr( $order_id ); ?>" />
```

### ⚫ XSS — `classes/paymentSBPS.class.php:4299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentSBPS.class.php
+++ b/classes/paymentSBPS.class.php
@@ -4299 +4299 @@
+// FIX: esc_html( $curent_url )   /* or esc_attr / wp_kses_post depending on context */
 <input name="usces_referer" type="hidden" id="usces_referer" value="<?php echo esc_url( $curent_url ); ?>" />
```

### ⚫ XSS — `classes/paymentWelcart.class.php:5317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentWelcart.class.php
+++ b/classes/paymentWelcart.class.php
@@ -5317 +5317 @@
+// FIX: esc_html( $curent_url )   /* or esc_attr / wp_kses_post depending on context */
 <input name="usces_referer" type="hidden" id="usces_referer" value="<?php echo esc_url( $curent_url ); ?>" />
```

### ⚫ XSS — `classes/paymentZeus.class.php:1661` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -1661 +1661 @@
+				// FIX: esc_html( $client_ip )   /* or esc_attr / wp_kses_post depending on context */
 				<td><input name="clientip" type="text" id="clid_zeus" value="<?php echo esc_attr( $client_ip ); ?>" class="regular-text" /></td>
```

### ⚫ XSS — `classes/paymentZeus.class.php:1798` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -1798 +1798 @@
+				// FIX: esc_html( $pay_cvs )   /* or esc_attr / wp_kses_post depending on context */
 				<td><label><input name="pay_cvs[]" type="checkbox" id="pay_cvs_D001" value="D001"<?php checked( in_array( 'D001', $pay_cvs, true ), true ); ?> /><span><?php echo esc_html( usces_get_conv_name( 'D001' ) ); ?></span></label></td>
```

### ⚫ XSS — `classes/paymentZeus.class.php:1801` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -1801 +1801 @@
+				// FIX: esc_html( $pay_cvs )   /* or esc_attr / wp_kses_post depending on context */
 				<td><label><input name="pay_cvs[]" type="checkbox" id="pay_cvs_D002" value="D002"<?php checked( in_array( 'D002', $pay_cvs, true ), true ); ?> /><span><?php echo esc_html( usces_get_conv_name( 'D002' ) ); ?></span></label></td>
```

### ⚫ XSS — `classes/paymentZeus.class.php:1804` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -1804 +1804 @@
+				// FIX: esc_html( $pay_cvs )   /* or esc_attr / wp_kses_post depending on context */
 				<td><label><input name="pay_cvs[]" type="checkbox" id="pay_cvs_D030" value="D030"<?php checked( in_array( 'D030', $pay_cvs, true ), true ); ?> /><span><?php echo esc_html( usces_get_conv_name( 'D030' ) ); ?></span></label></td>
```

### ⚫ XSS — `classes/paymentZeus.class.php:1807` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -1807 +1807 @@
+				// FIX: esc_html( $pay_cvs )   /* or esc_attr / wp_kses_post depending on context */
 				<td><label><input name="pay_cvs[]" type="checkbox" id="pay_cvs_D015" value="D015"<?php checked( in_array( 'D015', $pay_cvs, true ), true ); ?> /><span><?php echo esc_html( usces_get_conv_name( 'D015' ) ); ?></span></label></td>
```

### ⚫ XSS — `classes/paymentZeus.class.php:1810` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -1810 +1810 @@
+				// FIX: esc_html( $pay_cvs )   /* or esc_attr / wp_kses_post depending on context */
 				<td><label><input name="pay_cvs[]" type="checkbox" id="pay_cvs_D050" value="D050"<?php checked( in_array( 'D050', $pay_cvs, true ), true ); ?> /><span><?php echo esc_html( usces_get_conv_name( 'D050' ) ); ?></span></label></td>
```

### ⚫ XSS — `classes/paymentZeus.class.php:1813` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -1813 +1813 @@
+				// FIX: esc_html( $pay_cvs )   /* or esc_attr / wp_kses_post depending on context */
 				<td><label><input name="pay_cvs[]" type="checkbox" id="pay_cvs_D060" value="D060"<?php checked( in_array( 'D060', $pay_cvs, true ), true ); ?> /><span><?php echo esc_html( usces_get_conv_name( 'D060' ) ); ?></span></label></td>
```

### ⚫ XSS — `classes/paymentZeus.class.php:3681` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -3681 +3681 @@
+	// FIX: esc_html( $acting_flg )   /* or esc_attr / wp_kses_post depending on context */
 	<input type="hidden" id="acting" value="<?php echo esc_attr( $acting_flg ); ?>">
```

### ⚫ XSS — `classes/paymentZeus.class.php:6413` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -6413 +6413 @@
+// FIX: esc_html( $_SERVER['HTTP_REFERER'] )   /* or esc_attr / wp_kses_post depending on context */
 <div class="edit_pagenav"><a href="<?php echo esc_url( $_SERVER['HTTP_REFERER'] ); ?>" class="back-list"><span class="dashicons dashicons-list-view"></span><?php esc_html_e( 'Back to the continue members list', 'dlseller' ); ?></a></div>
```

### ⚫ XSS — `classes/paymentZeus.class.php:6430` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -6430 +6430 @@
+				// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 				<td><?php echo esc_html( $order_id ); ?></td>
```

### ⚫ XSS — `classes/paymentZeus.class.php:6556` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -6556 +6556 @@
+// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 <input name="order_id" type="hidden" id="order_id" value="<?php echo esc_attr( $order_id ); ?>" />
```

### ⚫ XSS — `classes/paymentZeus.class.php:6558` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/paymentZeus.class.php
+++ b/classes/paymentZeus.class.php
@@ -6558 +6558 @@
+// FIX: esc_html( $curent_url )   /* or esc_attr / wp_kses_post depending on context */
 <input name="usces_referer" type="hidden" id="usces_referer" value="<?php echo esc_url( $curent_url ); ?>" />
```

### ⚫ SQLI — `classes/usceshop.class.php:5726` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -5726 +5726 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $mem_email )   /* never interpolate raw */
 			$mem_email    = $wpdb->get_var( $wpdb->prepare( "SELECT mem_email FROM $member_table WHERE ID = %d LIMIT 1", trim( $_POST['member_id'] ) ) );
```

### ⚫ SQLI — `classes/usceshop.class.php:5728` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -5728 +5728 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $mem_ID )   /* never interpolate raw */
 				$mem_ID = $wpdb->get_var( $wpdb->prepare( "SELECT ID FROM $member_table WHERE mem_email = %s LIMIT 1", trim( $_POST['member']['email'] ) ) );
```

### ⚫ SQLI — `classes/usceshop.class.php:5816` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -5816 +5816 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $mem_email )   /* never interpolate raw */
 			$mem_email    = $wpdb->get_var( $wpdb->prepare( "SELECT mem_email FROM $member_table WHERE ID = %d LIMIT 1", trim( $_POST['member_id'] ) ) );
```

### ⚫ SQLI — `classes/usceshop.class.php:5818` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -5818 +5818 @@
+				// FIX: $wpdb->prepare( "... WHERE col = %s", $mem_ID )   /* never interpolate raw */
 				$mem_ID = $wpdb->get_var( $wpdb->prepare( "SELECT ID FROM $member_table WHERE mem_email = %s LIMIT 1", trim( $_POST['member']['email'] ) ) );
```

### ⚫ SQLI — `classes/usceshop.class.php:9587` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9587 +9587 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $meta_list )   /* never interpolate raw */
 		$meta_list = $wpdb->get_results( $wpdb->prepare( "SELECT meta_key, meta_value FROM $table WHERE post_id = %d ORDER BY $orderby $order", $post_id ), ARRAY_A );
```

### ⚫ SQLI — `classes/usceshop.class.php:9603` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/usceshop.class.php
+++ b/classes/usceshop.class.php
@@ -9603 +9603 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $meta_list )   /* never interpolate raw */
 		$meta_list = $wpdb->get_results( $wpdb->prepare( "SELECT meta_key, meta_value FROM $table WHERE post_id = %d ORDER BY $orderby $order", $post_id ), ARRAY_A );
```

### ⚫ XSS — `extensions/VerifyMembersEmail/verify_members_email.php:1167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/extensions/VerifyMembersEmail/verify_members_email.php
+++ b/extensions/VerifyMembersEmail/verify_members_email.php
@@ -1167 +1167 @@
+				// FIX: esc_html( $_POST['memeditauth'] )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="hidden" name="memeditauth" value="' . esc_attr( $_POST['memeditauth'] ) . '">';
```

### ⚫ XSS — `extensions/VerifyMembersEmail/verify_members_email.php:1170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/extensions/VerifyMembersEmail/verify_members_email.php
+++ b/extensions/VerifyMembersEmail/verify_members_email.php
@@ -1170 +1170 @@
+			// FIX: esc_html( $_POST['memeditauth'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="memeditauth" value="' . esc_attr( $_POST['memeditauth'] ) . '">';
```

### ⚫ SQLI — `functions/function.php:4895` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/function.php
+++ b/functions/function.php
@@ -4895 +4895 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $order_condition )   /* never interpolate raw */
 	$order_condition = $wpdb->get_var( $wpdb->prepare( "SELECT order_condition FROM {$wpdb->prefix}usces_order WHERE ID = %d", $order_id ) );
```

### ⚫ XSS — `functions/item_post.php:349` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -349 +349 @@
+		// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 		<table id="itemsku-<?php echo esc_attr( $id ); ?>" class="metastufftable">
```

### ⚫ XSS — `functions/item_post.php:352` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -352 +352 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<td class="item-sku-key"><input name="itemsku[<?php echo esc_attr( $id ); ?>][key]" id="itemsku[<?php echo esc_attr( $id ); ?>][key]" class="skuname metaboxfield" type="text" value="<?php echo esc_attr( $key ); ?>" /></td>
```

### ⚫ XSS — `functions/item_post.php:353` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -353 +353 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<td class="item-sku-cprice"><input name="itemsku[<?php echo esc_attr( $id ); ?>][cprice]" id="itemsku[<?php echo esc_attr( $id ); ?>][cprice]" class="skuprice metaboxfield" type="text" value="<?php echo esc_attr( $cprice ); ?>" /></td>
```

### ⚫ XSS — `functions/item_post.php:354` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -354 +354 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<td class="item-sku-price"><input name="itemsku[<?php echo esc_attr( $id ); ?>][price]" id="itemsku[<?php echo esc_attr( $id ); ?>][price]" class="skuprice metaboxfield" type="text" value="<?php echo esc_attr( $price ); ?>" /></td>
```

### ⚫ XSS — `functions/item_post.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -355 +355 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<td class="item-sku-zaikonum"><input name="itemsku[<?php echo esc_attr( $id ); ?>][zaikonum]" id="itemsku[<?php echo esc_attr( $id ); ?>][zaikonum]" class="skuzaikonum metaboxfield" type="text" value="<?php echo esc_attr( $zaikonum ); ?>" /></td>
```

### ⚫ XSS — `functions/item_post.php:357` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -357 +357 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<select id="itemsku[<?php echo esc_attr( $id ); ?>][zaiko]" name="itemsku[<?php echo esc_attr( $id ); ?>][zaiko]" class="skuzaiko metaboxfield">
```

### ⚫ XSS — `functions/item_post.php:369` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -369 +369 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<td class="item-sku-key"><input name="itemsku[<?php echo esc_attr( $id ); ?>][skudisp]" id="itemsku[<?php echo esc_attr( $id ); ?>][skudisp]" class="skudisp metaboxfield" type="text" value="<?php echo esc_attr( $skudisp ); ?>" />
```

### ⚫ XSS — `functions/item_post.php:371` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -371 +371 @@
+				// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 				<td class="item-sku-cprice"><input name="itemsku[<?php echo esc_attr( $id ); ?>][skuunit]" id="itemsku[<?php echo esc_attr( $id ); ?>][skuunit]" class="skuunit metaboxfield" type="text" value="<?php echo esc_attr( $skuunit ); ?>" /></td>
```

### ⚫ XSS — `functions/item_post.php:377` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -377 +377 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<select id="itemsku[<?php echo esc_attr( $id ); ?>][skugptekiyo]" name="itemsku[<?php echo esc_attr( $id ); ?>][skugptekiyo]" class="skugptekiyo metaboxfield">
```

### ⚫ XSS — `functions/item_post.php:386` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -386 +386 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="skusubmit-<?php echo esc_attr( $id ); ?>" class="submit">
```

### ⚫ XSS — `functions/item_post.php:387` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -387 +387 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="deleteitemsku[<?php echo esc_attr( $id ); ?>]" id="deleteitemsku[<?php echo esc_attr( $id ); ?>]" type="button" class="button" value="<?php esc_attr_e( 'Delete' ); ?>" onclick="if( jQuery('#post_ID').val() < 0 ) return; itemSku.post('deleteitemsku', <?php echo esc_attr( $id ); ?>);" />
```

### ⚫ XSS — `functions/item_post.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -388 +388 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="updateitemsku[<?php echo esc_attr( $id ); ?>]" id="updateitemsku[<?php echo esc_attr( $id ); ?>]" type="button" class="button" value="<?php esc_attr_e( 'Update' ); ?>" onclick="if( jQuery('#post_ID').val() < 0 ) return; itemSku.post('updateitemsku', <?php echo esc_attr( $id ); ?>);" />
```

### ⚫ XSS — `functions/item_post.php:389` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -389 +389 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="itemsku[<?php echo esc_attr( $id ); ?>][sort]" id="itemsku[<?php echo esc_attr( $id ); ?>][sort]" type="hidden" value="<?php echo esc_attr( $sort ); ?>" />
```

### ⚫ XSS — `functions/item_post.php:392` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -392 +392 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="itemsku_loading-<?php echo esc_attr( $id ); ?>" class="meta_submit_loading"></div>
```

### ⚫ XSS — `functions/item_post.php:751` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -751 +751 @@
+		// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 		<table id="itemopt-<?php echo esc_attr( $id ); ?>" class="metastufftable">
```

### ⚫ XSS — `functions/item_post.php:755` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -755 +755 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<div><input name="itemopt[<?php echo esc_attr( $id ); ?>][name]" id="itemopt[<?php echo esc_attr( $id ); ?>][name]" class="metaboxfield" type="text" size="20" value="<?php echo esc_attr( $name ); ?>" /></div>
```

### ⚫ XSS — `functions/item_post.php:757` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -757 +757 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						<select name="itemopt[<?php echo esc_attr( $id ); ?>][means]" id="itemopt[<?php echo esc_attr( $id ); ?>][means]"><?php wel_esc_script_e( $meansoption ); ?></select>
```

### ⚫ XSS — `functions/item_post.php:758` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -758 +758 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						<label for="itemopt[<?php echo esc_attr( $id ); ?>][essential]"><input name="itemopt[<?php echo esc_attr( $id ); ?>][essential]" id="itemopt[<?php echo esc_attr( $id ); ?>][essential]" type="checkbox" value="1"<?php echo esc_attr( $essential ); ?> class="metaboxcheckfield" /><?php esc_html_e( 'Required','usces' ); ?></label>
```

### ⚫ XSS — `functions/item_post.php:762` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -762 +762 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<textarea name="itemopt[<?php echo esc_attr( $id ); ?>][value]" id="itemopt[<?php echo esc_attr( $id ); ?>][value]" class="metaboxfield"><?php echo esc_html( $value ); ?></textarea>
```

### ⚫ XSS — `functions/item_post.php:767` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -767 +767 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="itemoptsubmit-<?php echo esc_attr( $id ); ?>" class="submit">
```

### ⚫ XSS — `functions/item_post.php:768` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -768 +768 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="deleteitemopt[<?php echo esc_attr( $id ); ?>]" id="deleteitemopt[<?php echo esc_attr( $id ); ?>]" type="button" class="button" value="<?php esc_attr_e( 'Delete' ); ?>" onclick="if( jQuery('#post_ID').val() < 0 ) return; itemOpt.post('deleteitemopt', <?php echo esc_attr( $id ); ?>);" />
```

### ⚫ XSS — `functions/item_post.php:769` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -769 +769 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="updateitemopt[<?php echo esc_attr( $id ); ?>]" id="updateitemopt[<?php echo esc_attr( $id ); ?>]" type="button" class="button" value="<?php esc_attr_e( 'Update' ); ?>" onclick="if( jQuery('#post_ID').val() < 0 ) return; itemOpt.post('updateitemopt', <?php echo esc_attr( $id ); ?>);" />
```

### ⚫ XSS — `functions/item_post.php:770` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -770 +770 @@
+						// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 						<input name="itemopt[<?php echo esc_attr( $id ); ?>][sort]" id="itemopt[<?php echo esc_attr( $id ); ?>][sort]" type="hidden" value="<?php echo esc_attr( $sort ); ?>" />
```

### ⚫ XSS — `functions/item_post.php:772` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -772 +772 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="itemopt_loading-<?php echo esc_attr( $id ); ?>" class="meta_submit_loading"></div>
```

### ⚫ XSS — `functions/item_post.php:3163` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/item_post.php
+++ b/functions/item_post.php
@@ -3163 +3163 @@
+		// FIX: esc_html( $sku['meta_id'] )   /* or esc_attr / wp_kses_post depending on context */
 		<select id="itemsku[<?php echo esc_attr( $sku['meta_id'] ); ?>][applicable_taxrate]" name="itemsku[<?php echo esc_attr( $sku['meta_id'] ); ?>][applicable_taxrate]" class="sku_applicable_taxrate" >
```

### ⚫ XSS — `functions/system_post.php:265` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/system_post.php
+++ b/functions/system_post.php
@@ -265 +265 @@
+					// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 					<div><input name="payment[<?php echo esc_attr( $id ); ?>][name]" id="payment[<?php echo esc_attr( $id ); ?>][name]" class="metaboxfield" type="text" value="<?php echo esc_attr( $name ); ?>" /></div>
```

### ⚫ XSS — `functions/template_func.php:2421` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/template_func.php
+++ b/functions/template_func.php
@@ -2421 +2421 @@
+// FIX: esc_html( $inq_name )   /* or esc_attr / wp_kses_post depending on context */
 <td><input name="inq_name" type="text" class="inquiry_name" value="<?php echo esc_attr( $inq_name ); ?>" /></td>
```

### ⚫ XSS — `functions/template_func.php:2425` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/template_func.php
+++ b/functions/template_func.php
@@ -2425 +2425 @@
+// FIX: esc_html( $inq_mailaddress )   /* or esc_attr / wp_kses_post depending on context */
 <td><input name="inq_mailaddress" type="text" class="inquiry_mailaddress" value="<?php echo esc_attr( $inq_mailaddress ); ?>" /></td>
```

### ⚫ XSS — `functions/template_func.php:2429` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/functions/template_func.php
+++ b/functions/template_func.php
@@ -2429 +2429 @@
+// FIX: esc_html( $inq_contents )   /* or esc_attr / wp_kses_post depending on context */
 <td><textarea name="inq_contents" class="inquiry_contents"><?php echo esc_attr( $inq_contents ); ?></textarea></td>
```

### ⚫ XSS — `includes/edit-form-advanced34.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/edit-form-advanced34.php
+++ b/includes/edit-form-advanced34.php
@@ -143 +143 @@
+// FIX: esc_html( $usces_referer )   /* or esc_attr / wp_kses_post depending on context */
 <input name="usces_referer" type="hidden" id="usces_referer" value="<?php echo esc_url( $usces_referer ); ?>" />
```

### ⚫ XSS — `includes/edit-form-advanced34.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/edit-form-advanced34.php
+++ b/includes/edit-form-advanced34.php
@@ -159 +159 @@
+// FIX: esc_html( $nonce_url )   /* or esc_attr / wp_kses_post depending on context */
 <div id="refbutton"><a href="<?php echo esc_url( $nonce_url ); ?>">[<?php esc_html_e( 'make a copy', 'usces' ); ?>]</a> <a href="<?php echo esc_url( $usces_referer ); ?>">[<?php esc_html_e( 'back to item list', 'usces' ); ?>]</a></div>
```

### ⚫ XSS — `includes/member_edit_form.php:117` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/member_edit_form.php
+++ b/includes/member_edit_form.php
@@ -117 +117 @@
+	// FIX: esc_html( $member_id )   /* or esc_attr / wp_kses_post depending on context */
 	welPageNav.checkShowNextprevPage( 'wel_member_current_page_ids', sub_uri_link, <?php echo esc_attr( $member_id ); ?> );
```

### ⚫ XSS — `includes/order_detail_rich_editor.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/order_detail_rich_editor.php
+++ b/includes/order_detail_rich_editor.php
@@ -68 +68 @@
+			// FIX: esc_html( $mode_str )   /* or esc_attr / wp_kses_post depending on context */
 			var modeControl = '<?php echo esc_attr( $mode_str ); ?>';
```

### ⚫ XSS — `includes/order_detail_rich_editor.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/order_detail_rich_editor.php
+++ b/includes/order_detail_rich_editor.php
@@ -69 +69 @@
+			// FIX: esc_html( $order_id )   /* or esc_attr / wp_kses_post depending on context */
 			var order_id = '<?php echo (int) $order_id; ?>';
```

### ⚫ XSS — `includes/order_edit_form.php:2317` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/order_edit_form.php
+++ b/includes/order_edit_form.php
@@ -2317 +2317 @@
+// FIX: esc_html( $usces_referer )   /* or esc_attr / wp_kses_post depending on context */
 <input name="usces_referer" type="hidden" id="usces_referer" value="<?php echo esc_url( $usces_referer ); ?>" />
```

### ⚫ XSS — `includes/usces_item_master_upload_register.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/usces_item_master_upload_register.php
+++ b/includes/usces_item_master_upload_register.php
@@ -130 +130 @@
+	// FIX: esc_html( $check_mode )   /* or esc_attr / wp_kses_post depending on context */
 	var check_mode = '<?php echo esc_js( $check_mode ); ?>';
```

### ⚫ SSRF — `classes/paymentPayPalCP.class.php:4423` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: UNSLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from UNSLASHED-REQUEST in admin_ajax, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### ⚫ SSRF — `classes/paymentPayPalCP.class.php:4527` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: UNSLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from UNSLASHED-REQUEST in admin_ajax, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

### ⚫ SSRF — `classes/paymentPayPalCP.class.php:4617` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: UNSLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from UNSLASHED-REQUEST in admin_ajax, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          usc-e-shop
Version:         2.11.33
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      349  FalsePositives(x-verified): 131
Root Cause:      usces_log( '[' . $this->acting_name . '] conv receipted : ' . print_r( $response
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
