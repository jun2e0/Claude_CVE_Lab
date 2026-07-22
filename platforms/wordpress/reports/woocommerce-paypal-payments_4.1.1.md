# Vulnerability Scan Report — `woocommerce-paypal-payments` v4.1.1

- Generated: 2026-07-22 13:15:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f29417d41df19acc0be50557580c74736271b56d1a65883fcd8b1ef15ea6f91a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 8 |

## Findings (candidates / confirmed)

### 🟢 XSS — `modules/ppcp-button/src/ButtonModule.php:221` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/modules/ppcp-button/src/ButtonModule.php
+++ b/modules/ppcp-button/src/ButtonModule.php
@@ -221 +221 @@
+// FIX: esc_html( $wc_order )   /* or esc_attr / wp_kses_post depending on context */
 echo "<script>location.href = '" . $wc_order->get_checkout_payment_url() . "' + location.hash;</script>";
```

## Cross-verified false positives

### ⚫ LFI — `modules/ppcp-api-client/src/Endpoint/WebhookEndpoint.php:250` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/ppcp-api-client/src/Endpoint/WebhookEndpoint.php
+++ b/modules/ppcp-api-client/src/Endpoint/WebhookEndpoint.php
@@ -250 +250 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = json_decode(file_get_contents('php://input'));
```

### ⚫ LFI — `modules/ppcp-button/src/Endpoint/RequestData.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/ppcp-button/src/Endpoint/RequestData.php
+++ b/modules/ppcp-button/src/Endpoint/RequestData.php
@@ -41 +41 @@
+        // FIX: use an allowlist; validate_file($stream) and restrict to a known base dir
         $stream = file_get_contents('php://input');
```

### ⚫ LFI — `modules/ppcp-fraud-protection/src/Recaptcha/Recaptcha.php:162` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/ppcp-fraud-protection/src/Recaptcha/Recaptcha.php
+++ b/modules/ppcp-fraud-protection/src/Recaptcha/Recaptcha.php
@@ -162 +162 @@
+            // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
             $request_body = file_get_contents('php://input');
```

### ⚫ LFI — `modules/ppcp-wc-gateway/src/Endpoint/RefreshFeatureStatusEndpoint.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/modules/ppcp-wc-gateway/src/Endpoint/RefreshFeatureStatusEndpoint.php
+++ b/modules/ppcp-wc-gateway/src/Endpoint/RefreshFeatureStatusEndpoint.php
@@ -91 +91 @@
+        // FIX: use an allowlist; validate_file($json) and restrict to a known base dir
         $json = json_decode(file_get_contents('php://input') ?: '', \true);
```

### ⚫ LFI — `modules/ppcp-paylater-configurator/src/Endpoint/GetConfig.php:39` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/modules/ppcp-paylater-configurator/src/Endpoint/GetConfig.php
+++ b/modules/ppcp-paylater-configurator/src/Endpoint/GetConfig.php
@@ -39 +39 @@
+            // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
             $input = file_get_contents('php://input');
```

### ⚫ XSS — `modules/ppcp-paypal-subscriptions/src/PayPalSubscriptionsModule.php:580` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/ppcp-paypal-subscriptions/src/PayPalSubscriptionsModule.php
+++ b/modules/ppcp-paypal-subscriptions/src/PayPalSubscriptionsModule.php
@@ -580 +580 @@
+        // FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="checkbox" id="ppcp_enable_subscription_product-' . esc_attr((string) $product->get_id()) . '" data-subs-plan="' . esc_attr((string) $plan_id) . '" name="_ppcp_enable_subscription_product" value="yes" ' . checked($enable_subscription_product, 'yes', \false) . '/>';
```

### ⚫ SQLI — `modules/ppcp-wc-gateway/src/Processor/OrderProcessor.php:292` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/ppcp-wc-gateway/src/Processor/OrderProcessor.php
+++ b/modules/ppcp-wc-gateway/src/Processor/OrderProcessor.php
@@ -292 +292 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $rows_updated )   /* never interpolate raw */
         $rows_updated = $wpdb->query($wpdb->prepare("UPDATE {$table}\n\t\t\t\tSET meta_value = %d\n\t\t\t\tWHERE {$id_column} = %d\n\t\t\t\tAND meta_key = '_ppcp_processing'\n\t\t\t\tAND meta_value < %d", $expiration, $order_id, $current_time));
```

### ⚫ SQLI — `modules/ppcp-wc-gateway/src/Processor/OrderProcessor.php:296` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/modules/ppcp-wc-gateway/src/Processor/OrderProcessor.php
+++ b/modules/ppcp-wc-gateway/src/Processor/OrderProcessor.php
@@ -296 +296 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $rows_inserted )   /* never interpolate raw */
         $rows_inserted = $wpdb->query($wpdb->prepare("INSERT INTO {$table} ({$id_column}, meta_key, meta_value)\n\t\t\t\tSELECT %d, '_ppcp_processing', %d\n\t\t\t\tFROM (SELECT 1) AS dummy\n\t\t\t\tWHERE NOT EXISTS (\n\t\t\t\t\tSELECT 1 FROM {$table} AS t WHERE t.{$id_column} = %d AND t.meta_key = '_ppcp_processing'\n\t\t\t\t)", $order_id, $expiration, $order_id));
```

---

```
======================================
Round Summary

Target:          woocommerce-paypal-payments
Version:         4.1.1
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 8
Root Cause:      echo "<script>location.href = '" . $wc_order->get_checkout_payment_url() . "' + 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
