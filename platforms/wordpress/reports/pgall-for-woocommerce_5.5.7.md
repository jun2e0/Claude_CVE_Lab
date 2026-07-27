# Vulnerability Scan Report — `pgall-for-woocommerce` v5.5.7

- Generated: 2026-07-27 10:18:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1133c162accbdf5eedb9e699d793e82f6c740df498c3f77bdcf030b05446ee5b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 16 |
| 🟢 likely_true_positive_dataflow | 11 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/admin/class-pafw-admin-post-types.php:32` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-post-types.php
+++ b/includes/admin/class-pafw-admin-post-types.php
@@ -32 +32 @@
+			// FIX: esc_html( $selected_payment_gateway )   /* or esc_attr / wp_kses_post depending on context */
 			printf( __( '<option value="" %s>모든 결제수단</option>', 'pgall-for-woocommerce' ), $selected_payment_gateway == '' ? 'selected' : '' );
```

### 🟠 XSS — `includes/admin/class-pafw-admin-post-types.php:35` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches printf with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches printf

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-post-types.php
+++ b/includes/admin/class-pafw-admin-post-types.php
@@ -35 +35 @@
+				// FIX: esc_html( $payment_gateway )   /* or esc_attr / wp_kses_post depending on context */
 				printf( '<option value="%s" %s>%s</option>', $payment_gateway->id, $selected_payment_gateway == $payment_gateway->id ? 'selected' : '', $payment_gateway->title );
```

### 🟠 XSS — `includes/class-pafw-payment-gateway.php:574` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-pafw-payment-gateway.php
+++ b/includes/class-pafw-payment-gateway.php
@@ -574 +574 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				$this->add_log( "[오류] " . $message . "\n" . print_r( wc_clean( $_REQUEST ), true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php:215` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
+++ b/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
@@ -215 +215 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					$this->add_log( print_r( wc_clean( $_REQUEST ), true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php:220` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
+++ b/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
@@ -220 +220 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				$this->add_log( '[모바일] 모바일 가상계좌 입금통보 실패 : 결제 결과 이상 -  ' . $P_STATUS . "\n" . print_r( wc_clean( $_REQUEST ), true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php:229` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
+++ b/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
@@ -229 +229 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->add_log( $e->getMessage() . print_r( wc_clean( $_REQUEST ), true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php:238` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
+++ b/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
@@ -238 +238 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->add_log( '가상계좌 입금통보 시작 : ' . print_r( wc_clean( $_REQUEST ), true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php:316` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
+++ b/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
@@ -316 +316 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				$this->add_log( print_r( wc_clean( $_REQUEST ), true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php:325` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
+++ b/includes/gateways/inicis/class-wc-gateway-inicis-stdvbank.php
@@ -325 +325 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->add_log( $e->getMessage() . print_r( wc_clean( $_REQUEST ), true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/lguplus/class-wc-gateway-lguplus-vbank.php:142` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/lguplus/class-wc-gateway-lguplus-vbank.php
+++ b/includes/gateways/lguplus/class-wc-gateway-lguplus-vbank.php
@@ -142 +142 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					$this->add_log( print_r( wc_clean( $_REQUEST ), true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/nicepay/class-wc-gateway-nicepay-vbank.php:217` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/nicepay/class-wc-gateway-nicepay-vbank.php
+++ b/includes/gateways/nicepay/class-wc-gateway-nicepay-vbank.php
@@ -217 +217 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					$this->add_log( "[오류] " . $e->getMessage() . "\n" . print_r( $_REQUEST, true ) ); // phpcs:ignore 	WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/payco/class-wc-gateway-payco.php:161` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/payco/class-wc-gateway-payco.php
+++ b/includes/gateways/payco/class-wc-gateway-payco.php
@@ -161 +161 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				$this->add_log( "do_deposit_noti()\n" . print_r( $_REQUEST, true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/payco/class-wc-gateway-payco.php:218` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/payco/class-wc-gateway-payco.php
+++ b/includes/gateways/payco/class-wc-gateway-payco.php
@@ -218 +218 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->add_log( 'escrow_register_delivery_info' . print_r( $_REQUEST, true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/settlepg/class-wc-gateway-settlepg-vbank.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/settlepg/class-wc-gateway-settlepg-vbank.php
+++ b/includes/gateways/settlepg/class-wc-gateway-settlepg-vbank.php
@@ -54 +54 @@
+				// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				$this->add_log( '가상계좌 입금통보 시작 : ' . print_r( wc_clean( $_REQUEST ), true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/settlevbank/class-wc-gateway-settlevbank.php:82` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/settlevbank/class-wc-gateway-settlevbank.php
+++ b/includes/gateways/settlevbank/class-wc-gateway-settlevbank.php
@@ -82 +82 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			$this->add_log( '010가상계좌 입금통보 시작 : ' . print_r( wc_clean( $_REQUEST ), true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/gateways/tosspayments/class-wc-gateway-tosspayments-vbank.php:125` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/tosspayments/class-wc-gateway-tosspayments-vbank.php
+++ b/includes/gateways/tosspayments/class-wc-gateway-tosspayments-vbank.php
@@ -125 +125 @@
+					// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 					$this->add_log( print_r( wc_clean( $_REQUEST ), true ) );  // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟢 SQLI — `includes/admin/class-pafw-admin-payment-statistics.php:30` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $date_from/$date_to)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-payment-statistics.php
+++ b/includes/admin/class-pafw-admin-payment-statistics.php
@@ -30 +30 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/class-pafw-admin-payment-statistics.php:64` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $date_from/$date_to)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-payment-statistics.php
+++ b/includes/admin/class-pafw-admin-payment-statistics.php
@@ -64 +64 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/class-pafw-admin-payment-statistics.php:98` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $date_from/$date_to)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-payment-statistics.php
+++ b/includes/admin/class-pafw-admin-payment-statistics.php
@@ -98 +98 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/class-pafw-admin-payment-statistics.php:131` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $date_from/$date_to)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-payment-statistics.php
+++ b/includes/admin/class-pafw-admin-payment-statistics.php
@@ -131 +131 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/class-pafw-admin-payment-statistics.php:166` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $date_from/$date_to)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-payment-statistics.php
+++ b/includes/admin/class-pafw-admin-payment-statistics.php
@@ -166 +166 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/class-pafw-admin-payment-statistics.php:202` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $date_from/$date_to)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-payment-statistics.php
+++ b/includes/admin/class-pafw-admin-payment-statistics.php
@@ -202 +202 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/class-pafw-admin-sales.php:134` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $date_from/$date_to)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-sales.php
+++ b/includes/admin/class-pafw-admin-sales.php
@@ -134 +134 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/class-pafw-admin-sales.php:201` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $date_from/$date_to)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-sales.php
+++ b/includes/admin/class-pafw-admin-sales.php
@@ -201 +201 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 SQLI — `includes/admin/class-pafw-admin-sales.php:268` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $date_from/$date_to)]: taint reaches wpdb->get_results

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-pafw-admin-sales.php
+++ b/includes/admin/class-pafw-admin-sales.php
@@ -268 +268 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 DESERIALIZE — `includes/class-pafw-simple-pay.php:86` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-pafw-simple-pay.php
+++ b/includes/class-pafw-simple-pay.php
@@ -86 +86 @@
+// FIX: json_decode($order) OR unserialize($order, ['allowed_classes' => false])
 $order = maybe_unserialize( get_transient( $order_id ) );
```

### 🟢 XSS — `includes/gateways/tosspayments/class-wc-gateway-tosspayments-vbank.php:61` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/gateways/tosspayments/class-wc-gateway-tosspayments-vbank.php
+++ b/includes/gateways/tosspayments/class-wc-gateway-tosspayments-vbank.php
@@ -61 +61 @@
+// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 $this->add_log( print_r( $payload, true ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

## Cross-verified false positives

### ⚫ LFI — `includes/gateways/tosspayments/class-wc-gateway-tosspayments-vbank.php:58` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/tosspayments/class-wc-gateway-tosspayments-vbank.php
+++ b/includes/gateways/tosspayments/class-wc-gateway-tosspayments-vbank.php
@@ -58 +58 @@
+				// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 				$json    = file_get_contents( 'php://input' );
```

### ⚫ XSS — `includes/pafw-functions.php:194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/pafw-functions.php
+++ b/includes/pafw-functions.php
@@ -194 +194 @@
+			// FIX: esc_html( $_GET )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<meta http-equiv="refresh" content="0; url=' . esc_url( pafw_get_unslash( $_GET, 'redirect' ) ) . '" />';
```

### ⚫ XSS — `templates/checkout/token.php:40` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/checkout/token.php
+++ b/templates/checkout/token.php
@@ -40 +40 @@
+                // FIX: esc_html( $payment_token )   /* or esc_attr / wp_kses_post depending on context */
                 <li class="payment-method token <?php echo $payment_token->get_id() == $token ? 'selected' : ''; ?>" data-token="<?php echo esc_attr( $payment_token->get_id() ); ?>" data-payment_method="<?php echo esc_attr( $payment_token->get_gateway_id() ); ?>" data-method_type="token">
```

### ⚫ XSS — `templates/checkout/token.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/checkout/token.php
+++ b/templates/checkout/token.php
@@ -52 +52 @@
+        // FIX: esc_html( $is_saved_token )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="issavedtoken" value="<?php echo esc_attr( $is_saved_token ); ?>">
```

### ⚫ XSS — `templates/checkout/token.php:53` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/checkout/token.php
+++ b/templates/checkout/token.php
@@ -53 +53 @@
+        // FIX: esc_html( $token )   /* or esc_attr / wp_kses_post depending on context */
         <input type="hidden" name="token" value="<?php echo esc_attr( $token ); ?>">
```

---

```
======================================
Round Summary

Target:          pgall-for-woocommerce
Version:         5.5.7
Finding:         xss via printf
Status:          likely_true_positive
Candidates:      27  FalsePositives(x-verified): 5
Root Cause:      printf( __( '<option value="" %s>모든 결제수단</option>', 'pgall-for-woocommerce' ), $
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
