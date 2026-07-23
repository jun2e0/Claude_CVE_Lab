# Vulnerability Scan Report — `print-invoices-packing-slip-labels-for-woocommerce` v4.9.7

- Generated: 2026-07-23 03:23:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4e7c6ec6bc22c323eafc16bb0fb3bd8bafa8d712e57a0c5e986b718a9d24ba63`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 8 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-wf-woocommerce-packing-list-admin.php:960` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/admin/class-wf-woocommerce-packing-list-admin.php
+++ b/admin/class-wf-woocommerce-packing-list-admin.php
@@ -960 +960 @@
+		// FIX: esc_html( $_REQUEST['print_packinglist'] )   /* or esc_attr / wp_kses_post depending on context */
 		if ( isset( $_REQUEST['print_packinglist'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized reason : guest users also need to print the document from the mail link
```

### 🟢 XSS — `admin/modules/customizer/customizer.php:92` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/admin/modules/customizer/customizer.php
+++ b/admin/modules/customizer/customizer.php
@@ -92 +92 @@
+// FIX: esc_html( $out['msg'] )   /* or esc_attr / wp_kses_post depending on context */
 $out['msg'] = __( 'There is no order with this given id', 'print-invoices-packing-slip-labels-for-woocommerce' );
```

### 🔵 LFI — `admin/class-wf-woocommerce-packing-list-admin.php:4412` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wf-woocommerce-packing-list-admin.php
+++ b/admin/class-wf-woocommerce-packing-list-admin.php
@@ -4412 +4412 @@
+						// FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
 						$contents = file_get_contents( $file );
```

### 🔵 XSS — `admin/class-wf-woocommerce-packing-list-admin.php:4431` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wf-woocommerce-packing-list-admin.php
+++ b/admin/class-wf-woocommerce-packing-list-admin.php
@@ -4431 +4431 @@
+												// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 												$error_message = __( 'Settings are empty', 'print-invoices-packing-slip-labels-for-woocommerce' );
```

### 🔵 XSS — `admin/class-wf-woocommerce-packing-list-admin.php:4478` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wf-woocommerce-packing-list-admin.php
+++ b/admin/class-wf-woocommerce-packing-list-admin.php
@@ -4478 +4478 @@
+										// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 										$error_message = __( 'Imported successfully', 'print-invoices-packing-slip-labels-for-woocommerce' );
```

### 🔵 XSS — `admin/class-wf-woocommerce-packing-list-admin.php:4482` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wf-woocommerce-packing-list-admin.php
+++ b/admin/class-wf-woocommerce-packing-list-admin.php
@@ -4482 +4482 @@
+									// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 									$error_message = __( 'Incorrect file', 'print-invoices-packing-slip-labels-for-woocommerce' );
```

### 🔵 XSS — `admin/class-wf-woocommerce-packing-list-admin.php:4486` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wf-woocommerce-packing-list-admin.php
+++ b/admin/class-wf-woocommerce-packing-list-admin.php
@@ -4486 +4486 @@
+								// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 								$error_message = __( 'Error: Empty JSON file', 'print-invoices-packing-slip-labels-for-woocommerce' );
```

### 🔵 XSS — `admin/class-wf-woocommerce-packing-list-admin.php:4490` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wf-woocommerce-packing-list-admin.php
+++ b/admin/class-wf-woocommerce-packing-list-admin.php
@@ -4490 +4490 @@
+							// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 							$error_message = __( 'Error: Invalid JSON data', 'print-invoices-packing-slip-labels-for-woocommerce' );
```

### 🔵 XSS — `admin/class-wf-woocommerce-packing-list-admin.php:4494` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wf-woocommerce-packing-list-admin.php
+++ b/admin/class-wf-woocommerce-packing-list-admin.php
@@ -4494 +4494 @@
+						// FIX: esc_html( $error_message )   /* or esc_attr / wp_kses_post depending on context */
 						$error_message  = __( 'Error uploading the file', 'print-invoices-packing-slip-labels-for-woocommerce' );
```

### 🔵 XSS — `admin/class-wf-woocommerce-packing-list-admin.php:4564` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches print, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/class-wf-woocommerce-packing-list-admin.php
+++ b/admin/class-wf-woocommerce-packing-list-admin.php
@@ -4564 +4564 @@
+					// FIX: esc_html( $_POST['wt_status_message'] )   /* or esc_attr / wp_kses_post depending on context */
 					$_POST['wt_status_message'] = __( 'Error:', 'print-invoices-packing-slip-labels-for-woocommerce' ) . $wpdb->last_error . __( 'Truncation did not complete as expected.', 'print-invoices-packing-slip-labels-for-woocommerce' );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/modules/banner/class-wt-mpdf-language-banner.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wt_pklist_dismiss_mpdf_banner`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_banner() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/views/admin-settings-debug.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/admin-settings-debug.php
+++ b/admin/views/admin-settings-debug.php
@@ -41 +41 @@
+				// FIX: esc_html( $reset_msg )   /* or esc_attr / wp_kses_post depending on context */
 				$reset_msg = (1 === intval($_POST['wt_reset_status']))  ? __("Reset successfully","print-invoices-packing-slip-labels-for-woocommerce") : sanitize_text_field(wp_unslash($_POST['wt_status_message']));
```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/class-wf-woocommerce-packing-list-review_request.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:close_banner_after_bulk_print_ipc`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Authenticated ajax process_user_action_for_banner_after_bulk_print_ipc() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          print-invoices-packing-slip-labels-for-woocommerce
Version:         4.9.7
Finding:         xss via print
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 2
Root Cause:      if ( isset( $_REQUEST['print_packinglist'] ) ) { // phpcs:ignore WordPress.Secur
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
