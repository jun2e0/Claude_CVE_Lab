# Vulnerability Scan Report — `zipmoney-payments-woocommerce` v2.3.32

- Generated: 2026-08-18 00:28:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8d2c2ae8e2fbd8c54bc453095bf54c41fbe7c5fe074ddb063264c275dc12d2a8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/class-wc-zipmoney-payment-gateway.php:347` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `delete_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches delete_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches delete_option

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-zipmoney-payment-gateway.php
+++ b/includes/class-wc-zipmoney-payment-gateway.php
@@ -347 +347 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					delete_option( sanitize_text_field( $_POST['checkout_id'] ) );
```

### 🟠 OPEN_REDIRECT — `includes/class-wc-zipmoney-payment-gateway.php:486` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-zipmoney-payment-gateway.php
+++ b/includes/class-wc-zipmoney-payment-gateway.php
@@ -486 +486 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $this, home_url() ) )
 					wp_redirect( $this->get_return_url( $result['order'] ) );
```

### 🟢 XSS — `includes/class-wc-zipmoney-payment-gateway-util.php:148` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-zipmoney-payment-gateway-util.php
+++ b/includes/class-wc-zipmoney-payment-gateway-util.php
@@ -148 +148 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 $message = print_r( $message, true );
```

### ⚪ SQLI — `includes/class-wc-zipmoney-payment-gateway.php:542` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-zipmoney-payment-gateway.php
+++ b/includes/class-wc-zipmoney-payment-gateway.php
@@ -542 +542 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 		$result       = $wpdb->get_results( "SELECT * FROM $tokenTable WHERE `customer_id` = $uid" );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/class-wc-zipmoney-payment-gateway.php:492` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-zipmoney-payment-gateway.php
+++ b/includes/class-wc-zipmoney-payment-gateway.php
@@ -492 +492 @@
+					// FIX: wp_safe_redirect( wp_validate_redirect( $result['redirect_url'], home_url() ) )
 					wp_redirect( esc_url( $result['redirect_url'] ) );
```

---

```
======================================
Round Summary

Target:          zipmoney-payments-woocommerce
Version:         2.3.32
Finding:         options_write via delete_option
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      delete_option( sanitize_text_field( $_POST['checkout_id'] ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
