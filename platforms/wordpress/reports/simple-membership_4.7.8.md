# Vulnerability Scan Report — `simple-membership` v4.7.8

- Generated: 2026-07-24 08:32:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d241890fb00d18ccb8e3fdc97d6dc030145f91af3c5c704072079674e0c3bf82`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 50 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 7 |

## Findings (candidates / confirmed)

### 🟠 LFI — `classes/class.swpm-utils-misc.php:236` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm-utils-misc.php
+++ b/classes/class.swpm-utils-misc.php
@@ -236 +236 @@
+            // FIX: use an allowlist; validate_file($pageURL) and restrict to a known base dir
             $pageURL = str_replace(':443', '', $pageURL);//remove any port number from the URL value (some hosts include the port number with this).
```

### 🟢 PATH_TRAVERSAL — `classes/class.swpm-log.php:88` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm-log.php
+++ b/classes/class.swpm-log.php
@@ -88 +88 @@
+// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 fwrite( $fp, $text );
```

### 🟢 XSS — `classes/class.swpm-log.php:107` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $array_to_write)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm-log.php
+++ b/classes/class.swpm-log.php
@@ -107 +107 @@
+// FIX: esc_html( $array_to_write )   /* or esc_attr / wp_kses_post depending on context */
 print_r( $array_to_write );
```

### 🟢 DESERIALIZE — `classes/class.swpm-utils-member.php:331` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $member_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm-utils-member.php
+++ b/classes/class.swpm-utils-member.php
@@ -331 +331 @@
+// FIX: json_decode($extra_info) OR unserialize($extra_info, ['allowed_classes' => false])
 $extra_info = maybe_unserialize( $member_record->extra_info );
```

### 🟢 DESERIALIZE — `classes/class.swpm-utils-member.php:343` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $subscr_id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm-utils-member.php
+++ b/classes/class.swpm-utils-member.php
@@ -343 +343 @@
+// FIX: json_decode($extra_info) OR unserialize($extra_info, ['allowed_classes' => false])
 $extra_info = maybe_unserialize( $member_record->extra_info );
```

### 🟢 XSS — `classes/class.swpm-utils-misc.php:207` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm-utils-misc.php
+++ b/classes/class.swpm-utils-misc.php
@@ -207 +207 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 echo '<p style="font-weight: bold;">The URL value you currently configured is: <br />' . $url . '</p>';
```

### 🟢 OPEN_REDIRECT — `classes/class.swpm-utils-misc.php:213` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header_location`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [interprocedural (param $url)]: taint reaches header_location

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm-utils-misc.php
+++ b/classes/class.swpm-utils-misc.php
@@ -213 +213 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
 header( 'Location: ' . $url );
```

### 🟢 HEADER_INJECTION — `classes/class.swpm-utils-misc.php:213` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $url)]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm-utils-misc.php
+++ b/classes/class.swpm-utils-misc.php
@@ -213 +213 @@
+// FIX: strip CR/LF and sanitize before header( $url )
 header( 'Location: ' . $url );
```

### 🟢 XSS — `classes/class.swpm-utils-misc.php:215` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $url)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm-utils-misc.php
+++ b/classes/class.swpm-utils-misc.php
@@ -215 +215 @@
+// FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
 echo '<meta http-equiv="refresh" content="0;url=' . $url . '" />';
```

### 🟢 SQLI — `ipn/swpm_handle_subsc_ipn.php:329` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $ipn_data)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/ipn/swpm_handle_subsc_ipn.php
+++ b/ipn/swpm_handle_subsc_ipn.php
@@ -329 +329 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $resultset )   /* never interpolate raw */
 $resultset = $wpdb->get_row(
```

### 🟢 SQLI — `ipn/swpm_handle_subsc_ipn.php:340` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [interprocedural (param $ipn_data)]: taint reaches wpdb->get_row

**Suggested fix (diff):**

```diff
--- a/ipn/swpm_handle_subsc_ipn.php
+++ b/ipn/swpm_handle_subsc_ipn.php
@@ -340 +340 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $resultset )   /* never interpolate raw */
 $resultset = $wpdb->get_row(
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_buy_now_button.php:235` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_paypal_buy_now_button.php
@@ -235 +235 @@
+// FIX: esc_html( $membership_level_id )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo SwpmUtils::membership_level_dropdown($membership_level_id); ?>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_buy_now_button.php:253` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_paypal_buy_now_button.php
@@ -253 +253 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="USD" <?php echo ($payment_currency == 'USD') ? 'selected="selected"' : ''; ?>>US Dollars ($)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_buy_now_button.php:257` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_paypal_buy_now_button.php
@@ -257 +257 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="BRL" <?php echo ($payment_currency == 'BRL') ? 'selected="selected"' : ''; ?>>Brazilian Real (R$)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_buy_now_button.php:261` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_paypal_buy_now_button.php
@@ -261 +261 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="DKK" <?php echo ($payment_currency == 'DKK') ? 'selected="selected"' : ''; ?>>Danish Krone</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_buy_now_button.php:265` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_paypal_buy_now_button.php
@@ -265 +265 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="IDR" <?php echo ($payment_currency == 'IDR') ? 'selected="selected"' : ''; ?>>Indonesia Rupiah</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_buy_now_button.php:269` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_paypal_buy_now_button.php
@@ -269 +269 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="MXN" <?php echo ($payment_currency == 'MXN') ? 'selected="selected"' : ''; ?>>Mexican Peso ($)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_buy_now_button.php:273` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_paypal_buy_now_button.php
@@ -273 +273 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="PLN" <?php echo ($payment_currency == 'PLN') ? 'selected="selected"' : ''; ?>>Polish Zloty</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_buy_now_button.php:277` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_paypal_buy_now_button.php
@@ -277 +277 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="KRW" <?php echo ($payment_currency == 'KRW') ? 'selected="selected"' : ''; ?>>South Korean Won</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_buy_now_button.php:281` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_paypal_buy_now_button.php
@@ -281 +281 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="THB" <?php echo ($payment_currency == 'THB') ? 'selected="selected"' : ''; ?>>Thai Baht</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:324` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -324 +324 @@
+// FIX: esc_html( $membership_level_id )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo SwpmUtils::membership_level_dropdown($membership_level_id); ?>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:334` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -334 +334 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="USD" <?php echo ($payment_currency == 'USD') ? 'selected="selected"' : ''; ?>>US Dollars ($)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:338` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -338 +338 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="BRL" <?php echo ($payment_currency == 'BRL') ? 'selected="selected"' : ''; ?>>Brazilian Real (R$)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:342` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -342 +342 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="DKK" <?php echo ($payment_currency == 'DKK') ? 'selected="selected"' : ''; ?>>Danish Krone</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:346` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -346 +346 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="IDR" <?php echo ($payment_currency == 'IDR') ? 'selected="selected"' : ''; ?>>Indonesia Rupiah</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:350` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -350 +350 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="MXN" <?php echo ($payment_currency == 'MXN') ? 'selected="selected"' : ''; ?>>Mexican Peso ($)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:354` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -354 +354 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="PLN" <?php echo ($payment_currency == 'PLN') ? 'selected="selected"' : ''; ?>>Polish Zloty</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:358` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -358 +358 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="KRW" <?php echo ($payment_currency == 'KRW') ? 'selected="selected"' : ''; ?>>South Korean Won</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:362` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -362 +362 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="THB" <?php echo ($payment_currency == 'THB') ? 'selected="selected"' : ''; ?>>Thai Baht</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:391` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -391 +391 @@
+// FIX: esc_html( $billing_cycle_term )   /* or esc_attr / wp_kses_post depending on context */
 <option value="D" <?php echo ($billing_cycle_term == 'D') ? 'selected="selected"' : ''; ?>>Day(s)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_paypal_subscription_button.php:441` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_paypal_subscription_button.php
+++ b/views/payments/payment-gateway/admin_paypal_subscription_button.php
@@ -441 +441 @@
+// FIX: esc_html( $trial_billing_cycle_term )   /* or esc_attr / wp_kses_post depending on context */
 <option value="D" <?php echo ($trial_billing_cycle_term == 'D') ? 'selected="selected"' : ''; ?>>Day(s)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_buy_now_button.php:334` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_buy_now_button.php
@@ -334 +334 @@
+// FIX: esc_html( $membership_level_id )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo SwpmUtils::membership_level_dropdown( $membership_level_id ); ?>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_buy_now_button.php:350` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_buy_now_button.php
@@ -350 +350 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="USD" <?php echo ( $payment_currency == 'USD' ) ? 'selected="selected"' : ''; ?>>US Dollars ($)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_buy_now_button.php:354` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_buy_now_button.php
@@ -354 +354 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="BRL" <?php echo ( $payment_currency == 'BRL' ) ? 'selected="selected"' : ''; ?>>Brazilian Real (R$)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_buy_now_button.php:358` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_buy_now_button.php
@@ -358 +358 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="DKK" <?php echo ( $payment_currency == 'DKK' ) ? 'selected="selected"' : ''; ?>>Danish Krone</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_buy_now_button.php:362` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_buy_now_button.php
@@ -362 +362 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="IDR" <?php echo ( $payment_currency == 'IDR' ) ? 'selected="selected"' : ''; ?>>Indonesia Rupiah</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_buy_now_button.php:366` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_buy_now_button.php
@@ -366 +366 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="MXN" <?php echo ( $payment_currency == 'MXN' ) ? 'selected="selected"' : ''; ?>>Mexican Peso ($)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_buy_now_button.php:370` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_buy_now_button.php
@@ -370 +370 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="PLN" <?php echo ( $payment_currency == 'PLN' ) ? 'selected="selected"' : ''; ?>>Polish Zloty</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_buy_now_button.php:374` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_buy_now_button.php
@@ -374 +374 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="SEK" <?php echo ( $payment_currency == 'SEK' ) ? 'selected="selected"' : ''; ?>>Swedish Krona</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_buy_now_button.php:378` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_buy_now_button.php
@@ -378 +378 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="TRY" <?php echo ( $payment_currency == 'TRY' ) ? 'selected="selected"' : ''; ?>>Turkish Lira</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php:404` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
@@ -404 +404 @@
+// FIX: esc_html( $membership_level_id )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo SwpmUtils::membership_level_dropdown( $membership_level_id ); ?>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php:420` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
@@ -420 +420 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="USD" <?php echo ( $payment_currency == 'USD' ) ? 'selected="selected"' : ''; ?>>US Dollars ($)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php:424` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
@@ -424 +424 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="BRL" <?php echo ( $payment_currency == 'BRL' ) ? 'selected="selected"' : ''; ?>>Brazilian Real (R$)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php:428` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
@@ -428 +428 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="DKK" <?php echo ( $payment_currency == 'DKK' ) ? 'selected="selected"' : ''; ?>>Danish Krone</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php:432` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
@@ -432 +432 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="IDR" <?php echo ( $payment_currency == 'IDR' ) ? 'selected="selected"' : ''; ?>>Indonesia Rupiah</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php:436` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
@@ -436 +436 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="MXN" <?php echo ( $payment_currency == 'MXN' ) ? 'selected="selected"' : ''; ?>>Mexican Peso ($)</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php:440` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
@@ -440 +440 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="PLN" <?php echo ( $payment_currency == 'PLN' ) ? 'selected="selected"' : ''; ?>>Polish Zloty</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php:444` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
@@ -444 +444 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="KRW" <?php echo ( $payment_currency == 'KRW' ) ? 'selected="selected"' : ''; ?>>South Korean Won</option>
```

### 🟢 XSS — `views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php:448` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
+++ b/views/payments/payment-gateway/admin_stripe_sca_buy_now_button.php
@@ -448 +448 @@
+// FIX: esc_html( $payment_currency )   /* or esc_attr / wp_kses_post depending on context */
 <option value="THB" <?php echo ( $payment_currency == 'THB' ) ? 'selected="selected"' : ''; ?>>Thai Baht</option>
```

### 🟢 XSS — `views/payments/payment-gateway/paypal_advanced_buy_now_button_shortcode_view.php:166` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/paypal_advanced_buy_now_button_shortcode_view.php
+++ b/views/payments/payment-gateway/paypal_advanced_buy_now_button_shortcode_view.php
@@ -166 +166 @@
+// FIX: esc_html( $sdk_src_url )   /* or esc_attr / wp_kses_post depending on context */
 <script src="<?php echo $sdk_src_url; ?>" data-partner-attribution-id="TipsandTricks_SP_PPCP" data-client-token="<?php echo $client_token; ?>"></script>
```

### 🟢 LFI — `views/payments/payment-gateway/paypal_button_shortcode_view.php:209` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/views/payments/payment-gateway/paypal_button_shortcode_view.php
+++ b/views/payments/payment-gateway/paypal_button_shortcode_view.php
@@ -209 +209 @@
+// FIX: use an allowlist; validate_file($billing_cycle_count) and restrict to a known base dir
 if ($billing_cycle_count > 1) { //do not include srt value if billing cycle count set to 1 or a negetive number.
```

### ⚪ SQLI — `classes/class.swpm-members.php:440` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/class.swpm-members.php
+++ b/classes/class.swpm-members.php
@@ -440 +440 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $members )   /* never interpolate raw */
 			$members = $wpdb->get_results( 'SELECT email, member_id FROM ' . $wpdb->prefix . 'swpm_members_tbl ' . " WHERE member_id IN ( $ids  ) " );
```

### 🟣 BROKEN_ACCESS_CONTROL — `ipn/swpm-stripe-sca-checkout-session-create.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:swpm_stripe_sca_create_checkout_session`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler handle_session_create() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `ipn/swpm-stripe-webhook-handler.php:15` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/ipn/swpm-stripe-webhook-handler.php
+++ b/ipn/swpm-stripe-webhook-handler.php
@@ -15 +15 @@
+		// FIX: use an allowlist; validate_file($input) and restrict to a known base dir
 		$input = @file_get_contents( 'php://input' );
```

### ⚫ LFI — `lib/paypal/class-swpm-paypal-webhook-event-handler.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/paypal/class-swpm-paypal-webhook-event-handler.php
+++ b/lib/paypal/class-swpm-paypal-webhook-event-handler.php
@@ -20 +20 @@
+		// FIX: use an allowlist; validate_file($event) and restrict to a known base dir
 		$event = file_get_contents( 'php://input' );
```

### ⚫ XSS — `views/admin_members_list.php:55` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin_members_list.php
+++ b/views/admin_members_list.php
@@ -55 +55 @@
+        // FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
         <input id="search_id-search-input" type="text" name="s" value="<?php echo isset($_REQUEST['s']) ? esc_attr(stripslashes($_REQUEST['s'])) : ''; ?>" />
```

### ⚫ XSS — `views/admin_members_list.php:63` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin_members_list.php
+++ b/views/admin_members_list.php
@@ -63 +63 @@
+    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>" />
```

### ⚫ XSS — `views/payments/admin_all_payment_transactions.php:14` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/payments/admin_all_payment_transactions.php
+++ b/views/payments/admin_all_payment_transactions.php
@@ -14 +14 @@
+            // FIX: esc_html( $_POST['swpm_txn_search'] )   /* or esc_attr / wp_kses_post depending on context */
             <input name="swpm_txn_search" type="text" size="40" value="<?php echo isset($_POST['swpm_txn_search']) ? esc_attr($_POST['swpm_txn_search']) : ''; ?>"/>
```

### ⚫ XSS — `views/payments/admin_all_payment_transactions.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/payments/admin_all_payment_transactions.php
+++ b/views/payments/admin_all_payment_transactions.php
@@ -22 +22 @@
+            // FIX: esc_html( $_POST['swpm_txn_search_by_member'] )   /* or esc_attr / wp_kses_post depending on context */
             <input name="swpm_txn_search_by_member" type="text" size="40" value="<?php echo isset($_POST['swpm_txn_search_by_member']) ? esc_attr($_POST['swpm_txn_search_by_member']) : ''; ?>"/>
```

### ⚫ XSS — `views/payments/admin_all_payment_transactions.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/payments/admin_all_payment_transactions.php
+++ b/views/payments/admin_all_payment_transactions.php
@@ -60 +60 @@
+    // FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
     <input type="hidden" name="page" value="<?php echo esc_attr($_REQUEST['page']); ?>" />
```

---

```
======================================
Round Summary

Target:          simple-membership
Version:         4.7.8
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      53  FalsePositives(x-verified): 7
Root Cause:      $pageURL = str_replace(':443', '', $pageURL);//remove any port number from the U
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
