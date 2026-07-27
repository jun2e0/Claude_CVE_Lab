# Vulnerability Scan Report — `wp-paypal` v1.2.3.44

- Generated: 2026-07-27 11:10:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `003ed71ada4399f5fedc9a511de44b2ce0dc38892056b547d70a3ba1303b88e7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 8 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `wp-paypal.php:691` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-paypal.php
+++ b/wp-paypal.php
@@ -691 +691 @@
+// FIX: esc_html( $paypal_options['purchase_email_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="purchase_email_enabled" type="checkbox" id="purchase_email_enabled" <?php if ($paypal_options['purchase_email_enabled'] == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 XSS — `wp-paypal.php:704` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-paypal.php
+++ b/wp-paypal.php
@@ -704 +704 @@
+// FIX: esc_html( $paypal_options['purchase_email_type'] )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo ($paypal_options['purchase_email_type'] === 'plain')?'selected="selected"':'';?> value="plain"><?php _e('Plain Text', 'wp-paypal')?></option>
```

### 🟢 XSS — `wp-paypal.php:724` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-paypal.php
+++ b/wp-paypal.php
@@ -724 +724 @@
+// FIX: esc_html( $paypal_options['sale_notification_email_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="sale_notification_email_enabled" type="checkbox" id="sale_notification_email_enabled" <?php if ($paypal_options['sale_notification_email_enabled'] == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 XSS — `wp-paypal.php:742` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-paypal.php
+++ b/wp-paypal.php
@@ -742 +742 @@
+// FIX: esc_html( $paypal_options['sale_notification_email_type'] )   /* or esc_attr / wp_kses_post depending on context */
 <option <?php echo ($paypal_options['sale_notification_email_type'] === 'plain')?'selected="selected"':'';?> value="plain"><?php _e('Plain Text', 'wp-paypal')?></option>
```

### 🟢 XSS — `wp-paypal.php:756` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-paypal.php
+++ b/wp-paypal.php
@@ -756 +756 @@
+// FIX: esc_html( $paypal_options['sale_notification_email_append_purchase_email'] )   /* or esc_attr / wp_kses_post depending on context */
 <input name="sale_notification_email_append_purchase_email" type="checkbox" id="sale_notification_email_append_purchase_email" <?php if (isset($paypal_options['sale_notification_email_append_purchase_email']) && $paypal_options['sale_notification_email_append_purchase_email'] == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 XSS — `wp-paypal.php:828` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-paypal.php
+++ b/wp-paypal.php
@@ -828 +828 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input name="enable_debug" type="checkbox" id="enable_debug" <?php if (get_option('wp_paypal_enable_debug') == '1') echo ' checked="checked"'; ?> value="1">
```

### 🟢 PATH_TRAVERSAL — `wp-paypal.php:1670` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $msg)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/wp-paypal.php
+++ b/wp-paypal.php
@@ -1670 +1670 @@
+// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 fwrite($fp, $text);
```

### 🟢 XSS — `wp-paypal.php:1681` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $array_msg)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/wp-paypal.php
+++ b/wp-paypal.php
@@ -1681 +1681 @@
+// FIX: esc_html( $array_msg )   /* or esc_attr / wp_kses_post depending on context */
 print_r($array_msg);
```

### 🔵 XSS — `wp-paypal.php:438` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wp-paypal.php
+++ b/wp-paypal.php
@@ -438 +438 @@
+                                                    // FIX: esc_html( $checkout_test_mode )   /* or esc_attr / wp_kses_post depending on context */
                                                     <input name="checkout_test_mode" type="checkbox" id="checkout_test_mode" <?php if ($checkout_test_mode == '1') echo ' checked="checked"'; ?> value="1">
```

### 🔵 XSS — `wp-paypal.php:500` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wp-paypal.php
+++ b/wp-paypal.php
@@ -500 +500 @@
+                                                    // FIX: esc_html( $checkout_load_scripts_globally )   /* or esc_attr / wp_kses_post depending on context */
                                                     <input name="checkout_load_scripts_globally" type="checkbox" id="checkout_load_scripts_globally" <?php if ($checkout_load_scripts_globally == '1') echo ' checked="checked"'; ?> value="1">
```

## Cross-verified false positives

### ⚫ SSRF — `paypal-ipn.php:35` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/paypal-ipn.php
+++ b/paypal-ipn.php
@@ -35 +35 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($paypal_adr, $params);
```

---

```
======================================
Round Summary

Target:          wp-paypal
Version:         1.2.3.44
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      <input name="purchase_email_enabled" type="checkbox" id="purchase_email_enabled"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
