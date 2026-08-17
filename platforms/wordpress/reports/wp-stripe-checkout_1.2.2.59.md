# Vulnerability Scan Report — `wp-stripe-checkout` v1.2.2.59

- Generated: 2026-08-17 04:03:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3e3e004fc05a18b1d9ab9b1df53c367adad8aa2b24a578fcf77965c8ac0d8960`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟢 likely_true_positive_dataflow | 13 |
| 🔵 inconclusive_authgated | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wp-stripe-checkout-product.php:209` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout-product.php
+++ b/wp-stripe-checkout-product.php
@@ -209 +209 @@
+                                            // FIX: esc_html( $phone_number_collection )   /* or esc_attr / wp_kses_post depending on context */
                                             <input name="_wpstripeco_product_phone_number_collection" type="checkbox" id="_wpstripeco_product_phone_number_collection" <?php if ($phone_number_collection == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟠 XSS — `wp-stripe-checkout-product.php:221` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout-product.php
+++ b/wp-stripe-checkout-product.php
@@ -221 +221 @@
+                                            // FIX: esc_html( $shipping_address_collection )   /* or esc_attr / wp_kses_post depending on context */
                                             <input name="_wpstripeco_product_shipping_address_collection" type="checkbox" id="_wpstripeco_product_shipping_address_collection" <?php if ($shipping_address_collection == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟠 XSS — `wp-stripe-checkout-product.php:238` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout-product.php
+++ b/wp-stripe-checkout-product.php
@@ -238 +238 @@
+                                            // FIX: esc_html( $allow_promotion_codes )   /* or esc_attr / wp_kses_post depending on context */
                                             <input name="_wpstripeco_product_allow_promotion_codes" type="checkbox" id="_wpstripeco_product_allow_promotion_codes" <?php if ($allow_promotion_codes == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟠 XSS — `wp-stripe-checkout-product.php:250` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout-product.php
+++ b/wp-stripe-checkout-product.php
@@ -250 +250 @@
+                                            // FIX: esc_html( $tax_id_collection )   /* or esc_attr / wp_kses_post depending on context */
                                             <input name="_wpstripeco_product_tax_id_collection" type="checkbox" id="_wpstripeco_product_tax_id_collection" <?php if ($tax_id_collection == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 OPEN_REDIRECT — `wp-stripe-checkout-process.php:455` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout-process.php
+++ b/wp-stripe-checkout-process.php
@@ -455 +455 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $session_url, home_url() ) )
 wp_redirect($session_url);
```

### 🟢 OPEN_REDIRECT — `wp-stripe-checkout-process.php:660` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [second-order stored->read]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout-process.php
+++ b/wp-stripe-checkout-process.php
@@ -660 +660 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $session_url, home_url() ) )
 wp_redirect($session_url);
```

### 🟢 XSS — `wp-stripe-checkout.php:485` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -485 +485 @@
+// FIX: esc_html( $stripe_options['stripe_testmode'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="stripe_testmode" type="checkbox" id="stripe_testmode" <?php if ($stripe_options['stripe_testmode'] == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 XSS — `wp-stripe-checkout.php:691` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -691 +691 @@
+// FIX: esc_html( $stripe_options['purchase_email_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="purchase_email_enabled" type="checkbox" id="purchase_email_enabled" <?php if ($stripe_options['purchase_email_enabled'] == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 XSS — `wp-stripe-checkout.php:704` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -704 +704 @@
+// FIX: esc_html( $stripe_options['purchase_email_type'] )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo ($stripe_options['purchase_email_type'] === 'plain')?'selected="selected"':'';?> value="plain"><?php _e('Plain Text', 'wp-stripe-checkout')?></option>
```

### 🟢 XSS — `wp-stripe-checkout.php:724` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -724 +724 @@
+// FIX: esc_html( $stripe_options['sale_notification_email_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="sale_notification_email_enabled" type="checkbox" id="sale_notification_email_enabled" <?php if ($stripe_options['sale_notification_email_enabled'] == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 XSS — `wp-stripe-checkout.php:742` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -742 +742 @@
+// FIX: esc_html( $stripe_options['sale_notification_email_type'] )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo ($stripe_options['sale_notification_email_type'] === 'plain')?'selected="selected"':'';?> value="plain"><?php _e('Plain Text', 'wp-stripe-checkout')?></option>
```

### 🟢 XSS — `wp-stripe-checkout.php:867` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -867 +867 @@
+// FIX: esc_html( $options['enable_debug'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="enable_debug" type="checkbox" id="enable_debug" <?php if ($options['enable_debug'] == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 OPTIONS_WRITE — `wp-stripe-checkout.php:1429` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_options)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -1429 +1429 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wp_stripe_checkout_options', $updated_options);
```

### 🟢 OPTIONS_WRITE — `wp-stripe-checkout.php:1433` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_options)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -1433 +1433 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wp_stripe_checkout_options', $updated_options);
```

### 🟢 OPTIONS_WRITE — `wp-stripe-checkout.php:1466` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_options)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -1466 +1466 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wp_stripe_checkout_email_options', $updated_options);
```

### 🟢 OPTIONS_WRITE — `wp-stripe-checkout.php:1470` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $new_options)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -1470 +1470 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('wp_stripe_checkout_email_options', $updated_options);
```

### 🟢 XSS — `wp-stripe-checkout.php:1535` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $array_msg)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -1535 +1535 @@
+// FIX: esc_html( $array_msg )   /* or esc_attr / wp_kses_post depending on context */
 print_r($array_msg);
```

### 🔵 OPTIONS_WRITE — `wp-stripe-checkout.php:391` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -391 +391 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('wp_stripe_checkout_verify_front_end_nonces', $verify_front_end_nonces);
```

### 🔵 OPTIONS_WRITE — `wp-stripe-checkout.php:393` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -393 +393 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('wp_stripe_checkout_load_scripts_globally', $load_scripts_globally);
```

### 🔵 OPTIONS_WRITE — `wp-stripe-checkout.php:395` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -395 +395 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('wp_stripe_checkout_show_deprecated_products', $show_deprecated_products);
```

### 🔵 XSS — `wp-stripe-checkout.php:547` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -547 +547 @@
+                                                    // FIX: esc_html( $verify_front_end_nonces )   /* or esc_attr / wp_kses_post depending on context */
                                                     <input name="verify_front_end_nonces" type="checkbox" id="verify_front_end_nonces" <?php if ($verify_front_end_nonces == '1') echo ' checked="checked"'; ?> value="1">
```

### 🔵 XSS — `wp-stripe-checkout.php:555` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -555 +555 @@
+                                                    // FIX: esc_html( $load_scripts_globally )   /* or esc_attr / wp_kses_post depending on context */
                                                     <input name="load_scripts_globally" type="checkbox" id="load_scripts_globally" <?php if ($load_scripts_globally == '1') echo ' checked="checked"'; ?> value="1">
```

### 🔵 XSS — `wp-stripe-checkout.php:563` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout.php
+++ b/wp-stripe-checkout.php
@@ -563 +563 @@
+                                                    // FIX: esc_html( $show_deprecated_products )   /* or esc_attr / wp_kses_post depending on context */
                                                     <input name="show_deprecated_products" type="checkbox" id="show_deprecated_products" <?php if ($show_deprecated_products == '1') echo ' checked="checked"'; ?> value="1">
```

## Cross-verified false positives

### ⚫ LFI — `wp-stripe-checkout-process-webhook.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-stripe-checkout-process-webhook.php
+++ b/wp-stripe-checkout-process-webhook.php
@@ -11 +11 @@
+    // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
     $body = @file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          wp-stripe-checkout
Version:         1.2.2.59
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      23  FalsePositives(x-verified): 1
Root Cause:      <input name="_wpstripeco_product_phone_number_collection" type="checkbox" id="_w
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
