# Vulnerability Scan Report — `checkoutwc-lite` v11.3.0

- Generated: 2026-07-26 04:31:41Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1e7b743f1f37066b98040e3f2668d36ee13753aa7b9094568191e052b4be1ab7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/Action/ClientSideLogger.php:55` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print_r with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/Action/ClientSideLogger.php
+++ b/includes/Action/ClientSideLogger.php
@@ -55 +55 @@
+		// FIX: esc_html( $log_data )   /* or esc_attr / wp_kses_post depending on context */
 		wc_get_logger()->error( 'CheckoutWC Client Side Error: ' . print_r( $log_data, true ), [ 'source' => 'checkout-wc' ] ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_print_r
```

### 🟠 XSS — `includes/Admin/Pages/PageAbstract.php:135` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Pages/PageAbstract.php
+++ b/includes/Admin/Pages/PageAbstract.php
@@ -135 +135 @@
+						// FIX: esc_html( $hide_settings_button )   /* or esc_attr / wp_kses_post depending on context */
 						<button type="button" id="cfw_admin_header_save_button" class="cfw-save-inactive cfw-shake-animation <?php echo $hide_settings_button ? 'invisible' : ''; ?> inline-flex items-center px-3.5 py-2 border border-transparent text-sm leading-4 font-medium rounded-full shadow-sm text-white bg-blue-600 hover:bg-blue-500 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-blue-500">
```

### 🟡 XSS — `includes/Compatibility/Gateways/KlarnaPayment.php:77` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Compatibility/Gateways/KlarnaPayment.php
+++ b/includes/Compatibility/Gateways/KlarnaPayment.php
@@ -77 +77 @@
+// FIX: esc_html( $kp )   /* or esc_attr / wp_kses_post depending on context */
 echo $kp->get_icon();
```

### 🟡 XSS — `includes/Compatibility/Gateways/KlarnaPayment.php:120` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Compatibility/Gateways/KlarnaPayment.php
+++ b/includes/Compatibility/Gateways/KlarnaPayment.php
@@ -120 +120 @@
+// FIX: esc_html( $kp )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( "cfw_payment_gateway_field_html_{$kp->id}", $field_html );
```

### 🟡 SSRF — `includes/Managers/Helpers/EDD_SL_Plugin_Updater.php:556` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Managers/Helpers/EDD_SL_Plugin_Updater.php
+++ b/includes/Managers/Helpers/EDD_SL_Plugin_Updater.php
@@ -556 +556 @@
+// FIX: wp_http_validate_url( $request ) + host allowlist before the request
 $request    = wp_remote_post( $this->api_url, array( 'timeout' => 15, 'sslverify' => $verify_ssl, 'body' => $api_params ) );
```

### 🟡 DESERIALIZE — `includes/Managers/Helpers/EDD_SL_Plugin_Updater.php:564` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Managers/Helpers/EDD_SL_Plugin_Updater.php
+++ b/includes/Managers/Helpers/EDD_SL_Plugin_Updater.php
@@ -564 +564 @@
+// FIX: json_decode($version_info) OR unserialize($version_info, ['allowed_classes' => false])
 $version_info->sections = maybe_unserialize( $version_info->sections );
```

### 🟡 XSS — `includes/Managers/Helpers/EDD_SL_Plugin_Updater.php:581` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/Managers/Helpers/EDD_SL_Plugin_Updater.php
+++ b/includes/Managers/Helpers/EDD_SL_Plugin_Updater.php
@@ -581 +581 @@
+// FIX: esc_html( $version_info )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div style="background:#fff;padding:10px;">' . $version_info->sections['changelog'] . '</div>';
```

### 🟢 LFI — `includes/Adapters/CartItemFactory.php:26` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $key)]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/Adapters/CartItemFactory.php
+++ b/includes/Adapters/CartItemFactory.php
@@ -26 +26 @@
+// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 $include  = $exists && $non_zero && $visible;
```

### 🟢 LFI — `includes/Admin/Pages/Advanced.php:209` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Pages/Advanced.php
+++ b/includes/Admin/Pages/Advanced.php
@@ -209 +209 @@
+// FIX: use an allowlist; validate_file($contents) and restrict to a known base dir
 $contents = file_get_contents( $dest_path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `includes/Admin/Pages/Advanced.php:205` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Pages/Advanced.php
+++ b/includes/Admin/Pages/Advanced.php
@@ -205 +205 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 if ( ! move_uploaded_file( $file_tmp_path, $dest_path ) ) {
```

### ⚫ XSS — `includes/Admin/Pages/Advanced.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Pages/Advanced.php
+++ b/includes/Admin/Pages/Advanced.php
@@ -59 +59 @@
+		// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 		<form name="settings" action="<?php echo esc_attr( sanitize_url( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) ) ); ?>" method="post"
```

### ⚫ XSS — `includes/Admin/Pages/Appearance.php:137` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Admin/Pages/Appearance.php
+++ b/includes/Admin/Pages/Appearance.php
@@ -137 +137 @@
+								// FIX: esc_html( $_SERVER['REQUEST_URI'] )   /* or esc_attr / wp_kses_post depending on context */
 								<form name="settings" action="<?php echo esc_attr( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) ) ); ?>" method="post">
```

---

```
======================================
Round Summary

Target:          checkoutwc-lite
Version:         11.3.0
Finding:         xss via print_r
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 3
Root Cause:      wc_get_logger()->error( 'CheckoutWC Client Side Error: ' . print_r( $log_data, t
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
