# Vulnerability Scan Report — `wordpress-simple-paypal-shopping-cart` v5.3.0

- Generated: 2026-07-24 00:20:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5d72bcb6fb3633d14534c1e13392e1035a604f95f204c96e0236b2f53a26411a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 6 |
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟢 XSS — `includes/admin/wp_shopping_cart_menu_email_settings.php:81` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/wp_shopping_cart_menu_email_settings.php
+++ b/includes/admin/wp_shopping_cart_menu_email_settings.php
@@ -81 +81 @@
+// FIX: esc_html( $wpsc_email_content_type )   /* or esc_attr / wp_kses_post depending on context */
 <option value="plain_text" <?php echo $wpsc_email_content_type == 'plain_text' ? 'selected' : ''; ?>>
```

### 🟢 DESERIALIZE — `includes/class-wpsc-cart.php:151` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $cart_cpt_id)]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/includes/class-wpsc-cart.php
+++ b/includes/class-wpsc-cart.php
@@ -151 +151 @@
+// FIX: json_decode($serialized_cart_object) OR unserialize($serialized_cart_object, ['allowed_classes' => false])
 return unserialize($serialized_cart_object); // Unserialize data to get the object
```

### 🟢 PATH_TRAVERSAL — `includes/wpsc-debug-logging-functions.php:80` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/includes/wpsc-debug-logging-functions.php
+++ b/includes/wpsc-debug-logging-functions.php
@@ -80 +80 @@
+// FIX: sanitize_file_name( basename( $fp ) ) + base-dir containment check
 fwrite( $fp, $text );
```

### 🟢 XSS — `includes/wpsc-debug-logging-functions.php:103` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $array_to_write)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/wpsc-debug-logging-functions.php
+++ b/includes/wpsc-debug-logging-functions.php
@@ -103 +103 @@
+// FIX: esc_html( $array_to_write )   /* or esc_attr / wp_kses_post depending on context */
 print_r( $array_to_write );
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

### 🟣 BROKEN_ACCESS_CONTROL — `includes/wpsc-misc-checkout-ajax-handler.php:5` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpsc_stripe_create_checkout_session`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wpsc_stripe_create_checkout_session() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/wpsc-misc-checkout-ajax-handler.php:4` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsc_stripe_create_checkout_session`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpsc_stripe_create_checkout_session() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/wp_shopping_cart_admin_ajax.php:8` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsc_mark_order_confirm`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpsc_mark_order_confirm() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/wpsc-misc-checkout-ajax-handler.php:242` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/wpsc-misc-checkout-ajax-handler.php
+++ b/includes/wpsc-misc-checkout-ajax-handler.php
@@ -242 +242 @@
+	// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 	$json = file_get_contents('php://input');
```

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

---

```
======================================
Round Summary

Target:          wordpress-simple-paypal-shopping-cart
Version:         5.3.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      9  FalsePositives(x-verified): 2
Root Cause:      <option value="plain_text" <?php echo $wpsc_email_content_type == 'plain_text' ?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
