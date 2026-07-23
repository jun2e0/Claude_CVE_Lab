# Vulnerability Scan Report — `invoicing` v2.8.56

- Generated: 2026-07-23 04:32:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f00606ef87b85d37c8d8b4822ed901f92b771c1d520c677e89a7dbf8f5b9ba4b`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 RCE — `includes/gateways/class-getpaid-paypal-gateway-ipn-handler.php:70` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-getpaid-paypal-gateway-ipn-handler.php
+++ b/includes/gateways/class-getpaid-paypal-gateway-ipn-handler.php
@@ -70 +70 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 			call_user_func( array( $this, 'ipn_txn_' . $posted['txn_type'] ), $invoice, $posted );
```

### 🟢 XSS — `includes/error-functions.php:205` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $log)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/error-functions.php
+++ b/includes/error-functions.php
@@ -205 +205 @@
+// FIX: esc_html( $log )   /* or esc_attr / wp_kses_post depending on context */
 $log = print_r( $log, true );
```

### 🟢 OPEN_REDIRECT — `includes/wpinv-general-functions.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/wpinv-general-functions.php
+++ b/includes/wpinv-general-functions.php
@@ -138 +138 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redirect, home_url() ) )
 wp_redirect( $redirect );
```

### 🔵 LFI — `includes/class-wpinv-ajax.php:1179` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpinv-ajax.php
+++ b/includes/class-wpinv-ajax.php
@@ -1179 +1179 @@
+            // FIX: use an allowlist; validate_file($_FILES['file']) and restrict to a known base dir
             file_get_contents( $_FILES['file']['tmp_name'] )
```

### ⚪ HEADER_INJECTION — `includes/class-wpinv-session-handler.php:130` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-wpinv-session-handler.php
+++ b/includes/class-wpinv-session-handler.php
@@ -130 +130 @@
+				// FIX: strip CR/LF and sanitize before header( $this )
 				$this->setcookie( $this->_cookie, $cookie_value, $this->_session_expiration, $this->use_secure_cookie(), true );
```

## Cross-verified false positives

### ⚫ LFI — `includes/gateways/class-getpaid-authorize-net-legacy-gateway.php:130` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/gateways/class-getpaid-authorize-net-legacy-gateway.php
+++ b/includes/gateways/class-getpaid-authorize-net-legacy-gateway.php
@@ -130 +130 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = @file_get_contents( 'php://input' );
```

### ⚫ XSS — `includes/admin/class-getpaid-anonymization-logs.php:60` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-getpaid-anonymization-logs.php
+++ b/includes/admin/class-getpaid-anonymization-logs.php
@@ -60 +60 @@
+                                // FIX: esc_html( $month )   /* or esc_attr / wp_kses_post depending on context */
                                 echo '<option value="' . esc_attr( $month->year_month ) . '"' . $selected . '>' . esc_html( $month->month_name . ' ' . $month->year ) . '</option>';
```

### ⚫ XSS — `includes/admin/subscriptions.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/subscriptions.php
+++ b/includes/admin/subscriptions.php
@@ -81 +81 @@
+			// FIX: esc_html( $_GET['status'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="status" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['status'] ) ) ); ?>" />
```

### ⚫ XSS — `includes/admin/subscriptions.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/subscriptions.php
+++ b/includes/admin/subscriptions.php
@@ -84 +84 @@
+			// FIX: esc_html( $_GET['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="orderby" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['orderby'] ) ) ); ?>" />
```

### ⚫ XSS — `includes/admin/subscriptions.php:87` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/subscriptions.php
+++ b/includes/admin/subscriptions.php
@@ -87 +87 @@
+			// FIX: esc_html( $_GET['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="order" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_GET['order'] ) ) ); ?>" />
```

### ⚫ XSS — `includes/admin/subscriptions.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/subscriptions.php
+++ b/includes/admin/subscriptions.php
@@ -90 +90 @@
+			// FIX: esc_html( $_REQUEST['s'] )   /* or esc_attr / wp_kses_post depending on context */
 			<input type="hidden" name="s" value="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_REQUEST['s'] ) ) ); ?>" />
```

---

```
======================================
Round Summary

Target:          invoicing
Version:         2.8.56
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 6
Root Cause:      call_user_func( array( $this, 'ipn_txn_' . $posted['txn_type'] ), $invoice, $pos
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
