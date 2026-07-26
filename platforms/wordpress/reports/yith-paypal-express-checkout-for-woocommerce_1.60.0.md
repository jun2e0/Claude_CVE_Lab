# Vulnerability Scan Report — `yith-paypal-express-checkout-for-woocommerce` v1.60.0

- Generated: 2026-07-26 03:28:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c48d721d3fe4ecad44ef7f4b927baeb47ccd43a4dd2a000531c13a3c44a58fbf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 6 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 6 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/class.yith-paypal-ec-ipn-handler.php:94` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class.yith-paypal-ec-ipn-handler.php
+++ b/includes/class.yith-paypal-ec-ipn-handler.php
@@ -94 +94 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			yith_paypal_ec()->ec->log_add_message( __( 'POST: ', 'yith-paypal-express-checkout-for-woocommerce' ) . print_r( $_POST, true ) ); //phpcs:ignore
```

### 🟠 XSS — `includes/integrations/bh-subscriptions/class.yith-paypal-ec-bh-subscriptions-gateway.php:270` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/integrations/bh-subscriptions/class.yith-paypal-ec-bh-subscriptions-gateway.php
+++ b/includes/integrations/bh-subscriptions/class.yith-paypal-ec-bh-subscriptions-gateway.php
@@ -270 +270 @@
+			// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 			error_log(print_r($_REQUEST, true));
```

### 🟠 XSS — `trunk/includes/class.yith-paypal-ec-ipn-handler.php:94` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/trunk/includes/class.yith-paypal-ec-ipn-handler.php
+++ b/trunk/includes/class.yith-paypal-ec-ipn-handler.php
@@ -94 +94 @@
+			// FIX: esc_html( $_POST )   /* or esc_attr / wp_kses_post depending on context */
 			yith_paypal_ec()->ec->log_add_message( __( 'POST: ', 'yith-paypal-express-checkout-for-woocommerce' ) . print_r( $_POST, true ) ); //phpcs:ignore
```

### 🟠 XSS — `trunk/includes/integrations/bh-subscriptions/class.yith-paypal-ec-bh-subscriptions-gateway.php:270` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/trunk/includes/integrations/bh-subscriptions/class.yith-paypal-ec-bh-subscriptions-gateway.php
+++ b/trunk/includes/integrations/bh-subscriptions/class.yith-paypal-ec-bh-subscriptions-gateway.php
@@ -270 +270 @@
+			// FIX: esc_html( $_REQUEST )   /* or esc_attr / wp_kses_post depending on context */
 			error_log(print_r($_REQUEST, true));
```

### 🟡 XSS — `plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php:390` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
+++ b/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
@@ -390 +390 @@
+// FIX: esc_html( $parsed_block )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo render_block( $parsed_block );  // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
```

### 🟡 LFI — `plugin-fw/templates/sysinfo/system-information-panel.php:68` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/templates/sysinfo/system-information-panel.php
+++ b/plugin-fw/templates/sysinfo/system-information-panel.php
@@ -68 +68 @@
+// FIX: use an allowlist; validate_file($sections) and restrict to a known base dir
 $sections = require_once $template_path;
```

### 🟡 LFI — `plugin-fw/templates/sysinfo/system-information-panel.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/templates/sysinfo/system-information-panel.php
+++ b/plugin-fw/templates/sysinfo/system-information-panel.php
@@ -101 +101 @@
+// FIX: use an allowlist; validate_file($template_path) and restrict to a known base dir
 require_once $template_path;
```

### 🟡 XSS — `trunk/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php:390` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/trunk/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
+++ b/trunk/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
@@ -390 +390 @@
+// FIX: esc_html( $parsed_block )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo render_block( $parsed_block );  // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>
```

### 🟡 LFI — `trunk/plugin-fw/templates/sysinfo/system-information-panel.php:68` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/trunk/plugin-fw/templates/sysinfo/system-information-panel.php
+++ b/trunk/plugin-fw/templates/sysinfo/system-information-panel.php
@@ -68 +68 @@
+// FIX: use an allowlist; validate_file($sections) and restrict to a known base dir
 $sections = require_once $template_path;
```

### 🟡 LFI — `trunk/plugin-fw/templates/sysinfo/system-information-panel.php:101` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/trunk/plugin-fw/templates/sysinfo/system-information-panel.php
+++ b/trunk/plugin-fw/templates/sysinfo/system-information-panel.php
@@ -101 +101 @@
+// FIX: use an allowlist; validate_file($template_path) and restrict to a known base dir
 require_once $template_path;
```

### 🟢 RCE — `plugin-fw/includes/class-yit-metabox.php:449` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/class-yit-metabox.php
+++ b/plugin-fw/includes/class-yit-metabox.php
@@ -449 +449 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $elements_value[ $key ] ) + allowlist
 $elements_value[ $key ][ $element['id'] ] = call_user_func( $element['yith-sanitize-callback'], $elements_value[ $key ][ $element['id'] ] );
```

### 🟢 RCE — `plugin-fw/includes/class-yit-metabox.php:460` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/class-yit-metabox.php
+++ b/plugin-fw/includes/class-yit-metabox.php
@@ -460 +460 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func( $field['yith-sanitize-callback'], $value );
```

### 🟢 RCE — `trunk/plugin-fw/includes/class-yit-metabox.php:449` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/trunk/plugin-fw/includes/class-yit-metabox.php
+++ b/trunk/plugin-fw/includes/class-yit-metabox.php
@@ -449 +449 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $elements_value[ $key ] ) + allowlist
 $elements_value[ $key ][ $element['id'] ] = call_user_func( $element['yith-sanitize-callback'], $elements_value[ $key ][ $element['id'] ] );
```

### 🟢 RCE — `trunk/plugin-fw/includes/class-yit-metabox.php:460` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/trunk/plugin-fw/includes/class-yit-metabox.php
+++ b/trunk/plugin-fw/includes/class-yit-metabox.php
@@ -460 +460 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value = call_user_func( $field['yith-sanitize-callback'], $value );
```

### 🔵 XSS — `plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php:300` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
+++ b/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
@@ -300 +300 @@
+				// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 				echo do_shortcode( apply_filters( 'yith_plugin_fw_gutenberg_shortcode', $shortcode, $current_action ) );
```

### 🔵 XSS — `trunk/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php:300` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/trunk/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
+++ b/trunk/plugin-fw/includes/builders/gutenberg/class-yith-gutenberg.php
@@ -300 +300 @@
+				// FIX: esc_html( $shortcode )   /* or esc_attr / wp_kses_post depending on context */
 				echo do_shortcode( apply_filters( 'yith_plugin_fw_gutenberg_shortcode', $shortcode, $current_action ) );
```

### ⚪ XSS — `includes/class.yith-paypal-ec-ipn-handler.php:151` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class.yith-paypal-ec-ipn-handler.php
+++ b/includes/class.yith-paypal-ec-ipn-handler.php
@@ -151 +151 @@
+				// FIX: esc_html( $posted )   /* or esc_attr / wp_kses_post depending on context */
 				yith_paypal_ec()->ec->log_add_message( __( 'Order Not Found: #:', 'yith-paypal-express-checkout-for-woocommerce' ) . print_r( $posted, 1 ) ); //phpcs:ignore
```

### ⚪ RCE — `includes/class.yith-paypal-ec-ipn-handler.php:186` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class.yith-paypal-ec-ipn-handler.php
+++ b/includes/class.yith-paypal-ec-ipn-handler.php
@@ -186 +186 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 					call_user_func( array( $this, 'payment_status_' . $posted['payment_status'] ), $order, $posted );
```

### ⚪ XSS — `trunk/includes/class.yith-paypal-ec-ipn-handler.php:151` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/trunk/includes/class.yith-paypal-ec-ipn-handler.php
+++ b/trunk/includes/class.yith-paypal-ec-ipn-handler.php
@@ -151 +151 @@
+				// FIX: esc_html( $posted )   /* or esc_attr / wp_kses_post depending on context */
 				yith_paypal_ec()->ec->log_add_message( __( 'Order Not Found: #:', 'yith-paypal-express-checkout-for-woocommerce' ) . print_r( $posted, 1 ) ); //phpcs:ignore
```

### ⚪ RCE — `trunk/includes/class.yith-paypal-ec-ipn-handler.php:186` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/trunk/includes/class.yith-paypal-ec-ipn-handler.php
+++ b/trunk/includes/class.yith-paypal-ec-ipn-handler.php
@@ -186 +186 @@
+					// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 					call_user_func( array( $this, 'payment_status_' . $posted['payment_status'] ), $order, $posted );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class.yith-paypal-ec.php:106` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_paypal_ec_dismiss_notice_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin-fw/includes/class-yit-metabox.php:86` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_plugin_fw_save_toggle_element_metabox`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_toggle_element() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin-fw/includes/class-yith-bh-onboarding.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_bh_onboarding`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `trunk/includes/class.yith-paypal-ec.php:106` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_paypal_ec_dismiss_notice_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `trunk/plugin-fw/includes/class-yit-metabox.php:86` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_plugin_fw_save_toggle_element_metabox`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_toggle_element() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `trunk/plugin-fw/includes/class-yith-bh-onboarding.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yith_bh_onboarding`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save_options() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `plugin-fw/includes/class-yit-ajax.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/class-yit-ajax.php
+++ b/plugin-fw/includes/class-yit-ajax.php
@@ -137 +137 @@
+			// FIX: use an allowlist; validate_file($request_include) and restrict to a known base dir
 			$request_include = isset( $_REQUEST['include'] ) && ! is_array( $_REQUEST['include'] ) ? explode( ',', sanitize_text_field( wp_unslash( $_REQUEST['include'] ) ) ) : array();
```

### ⚫ LFI — `trunk/plugin-fw/includes/class-yit-ajax.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/trunk/plugin-fw/includes/class-yit-ajax.php
+++ b/trunk/plugin-fw/includes/class-yit-ajax.php
@@ -137 +137 @@
+			// FIX: use an allowlist; validate_file($request_include) and restrict to a known base dir
 			$request_include = isset( $_REQUEST['include'] ) && ! is_array( $_REQUEST['include'] ) ? explode( ',', sanitize_text_field( wp_unslash( $_REQUEST['include'] ) ) ) : array();
```

---

```
======================================
Round Summary

Target:          yith-paypal-express-checkout-for-woocommerce
Version:         1.60.0
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      26  FalsePositives(x-verified): 2
Root Cause:      yith_paypal_ec()->ec->log_add_message( __( 'POST: ', 'yith-paypal-express-checko
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
