# Vulnerability Scan Report — `woocommerce-germanized` v4.0.10

- Generated: 2026-07-28 11:07:18Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7ad0ad0b2adc43088796fd8cf667edab1c0d41ae3f31bae2c4084644f2add3aa`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟢 SQLI — `packages/eu-order-withdrawal-button-for-woocommerce/src/Ajax.php:156` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. SQLI candidate via dataflow [multi-hop]: taint reaches wpdb->get_col

**Suggested fix (diff):**

```diff
--- a/packages/eu-order-withdrawal-button-for-woocommerce/src/Ajax.php
+++ b/packages/eu-order-withdrawal-button-for-woocommerce/src/Ajax.php
@@ -156 +156 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
 $ids = $wpdb->get_col(
```

### 🔵 LFI — `includes/class-wc-gzd-ajax.php:257` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gzd-ajax.php
+++ b/includes/class-wc-gzd-ajax.php
@@ -257 +257 @@
+			// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 			$args['include'] = array( absint( $term ) );
```

### 🔵 LFI — `includes/class-wc-gzd-ajax.php:291` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gzd-ajax.php
+++ b/includes/class-wc-gzd-ajax.php
@@ -291 +291 @@
+			// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 			$args['include'] = array( absint( $term ) );
```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-gzd-emails.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gzd-emails.php
+++ b/includes/class-wc-gzd-emails.php
@@ -218 +218 @@
+				// FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
 				$request_body = file_get_contents( 'php://input' );
```

### ⚫ XSS — `includes/admin/class-wc-gzd-admin-deposit-types.php:224` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wc-gzd-admin-deposit-types.php
+++ b/includes/admin/class-wc-gzd-admin-deposit-types.php
@@ -224 +224 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo esc_attr( $type ); ?>" <?php selected( $packaging_type, $type ); ?>><?php echo esc_html( $title ); ?></option>
```

### ⚫ XSS — `includes/admin/class-wc-gzd-admin-deposit-types.php:238` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wc-gzd-admin-deposit-types.php
+++ b/includes/admin/class-wc-gzd-admin-deposit-types.php
@@ -238 +238 @@
+							// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo esc_attr( $slug ); ?>" <?php selected( $packaging, $slug ); ?>><?php echo esc_html( $title ); ?></option>
```

### ⚫ XSS — `includes/admin/class-wc-gzd-admin-deposit-types.php:252` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-wc-gzd-admin-deposit-types.php
+++ b/includes/admin/class-wc-gzd-admin-deposit-types.php
@@ -252 +252 @@
+							// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 							<option value="<?php echo esc_attr( $type ); ?>" <?php selected( $tax_status, $type ); ?>><?php echo esc_html( $title ); ?></option>
```

### ⚫ XSS — `includes/wc-gzd-cart-functions.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wc-gzd-cart-functions.php
+++ b/includes/wc-gzd-cart-functions.php
@@ -245 +245 @@
+			// FIX: esc_html( $data['key'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo esc_html( $data['key'] ) . ': ' . wp_kses_post( $data['display'] ) . "\n" . '<br/>';
```

### ⚫ XSS — `packages/eu-order-withdrawal-button-for-woocommerce/src/Admin/WithdrawalTable.php:277` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/packages/eu-order-withdrawal-button-for-woocommerce/src/Admin/WithdrawalTable.php
+++ b/packages/eu-order-withdrawal-button-for-woocommerce/src/Admin/WithdrawalTable.php
@@ -277 +277 @@
+			// FIX: esc_html( $param )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="' . esc_attr( $param ) . '" value="' . esc_attr( sanitize_text_field( wp_unslash( $_GET[ $param ] ) ) ) . '" >'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
```

---

```
======================================
Round Summary

Target:          woocommerce-germanized
Version:         4.0.10
Finding:         sqli via wpdb->get_col
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 6
Root Cause:      $ids = $wpdb->get_col(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
