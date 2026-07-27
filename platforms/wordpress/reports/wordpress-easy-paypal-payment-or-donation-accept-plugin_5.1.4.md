# Vulnerability Scan Report — `wordpress-easy-paypal-payment-or-donation-accept-plugin` v5.1.4

- Generated: 2026-07-27 01:45:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c7af2658bceca3069381eb6d1ce2efb6f85eb7608279c9d7672296acab953e5b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 5 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `WP_Accept_Paypal_Payment.php:89` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/WP_Accept_Paypal_Payment.php
+++ b/WP_Accept_Paypal_Payment.php
@@ -89 +89 @@
+// FIX: esc_html( $before_title )   /* or esc_attr / wp_kses_post depending on context */
 echo $before_title . $wp_paypal_payment_widget_title_name_value . $after_title;
```

### 🟢 XSS — `admin/wpapp_admin_menu.php:377` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/wpapp_admin_menu.php
+++ b/admin/wpapp_admin_menu.php
@@ -377 +377 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input name="wpapp_collect_shipping_address" type="checkbox" <?php if ( get_option( 'wpapp_collect_shipping_address' ) == '1' ) echo ' checked="checked"'; ?> value="1" />
```

### 🟢 XSS — `admin/wpapp_admin_menu.php:387` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/wpapp_admin_menu.php
+++ b/admin/wpapp_admin_menu.php
@@ -387 +387 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <input name="wpapp_enable_debug_logging" type="checkbox" <?php if ( get_option( 'wpapp_enable_debug_logging' ) == '1' ) echo ' checked="checked"'; ?> value="1" />
```

### 🟢 RCE — `lib/paypal/class-tthq-paypal-utility-functions.php:236` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/paypal/class-tthq-paypal-utility-functions.php
+++ b/lib/paypal/class-tthq-paypal-utility-functions.php
@@ -236 +236 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $log_text_method ) + allowlist
 call_user_func(PayPal_PPCP_Config::$log_text_method, $data, $success, $end);
```

### 🟢 RCE — `lib/paypal/class-tthq-paypal-utility-functions.php:246` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $data)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/lib/paypal/class-tthq-paypal-utility-functions.php
+++ b/lib/paypal/class-tthq-paypal-utility-functions.php
@@ -246 +246 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $log_array_method ) + allowlist
 call_user_func(PayPal_PPCP_Config::$log_array_method, $data, $success, $end);
```

## Cross-verified false positives

### ⚫ LFI — `lib/paypal/class-tthq-paypal-webhook-event-handler.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/paypal/class-tthq-paypal-webhook-event-handler.php
+++ b/lib/paypal/class-tthq-paypal-webhook-event-handler.php
@@ -22 +22 @@
+		// FIX: use an allowlist; validate_file($event) and restrict to a known base dir
 		$event = file_get_contents( 'php://input' );
```

### ⚫ LFI — `wpapp_paypal_utility.php:9` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/wpapp_paypal_utility.php
+++ b/wpapp_paypal_utility.php
@@ -9 +9 @@
+    // FIX: use an allowlist; validate_file($raw_post_data) and restrict to a known base dir
     $raw_post_data = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          wordpress-easy-paypal-payment-or-donation-accept-plugin
Version:         5.1.4
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 2
Root Cause:      echo $before_title . $wp_paypal_payment_widget_title_name_value . $after_title;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
