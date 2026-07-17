# Vulnerability Scan Report — `wpforms-lite` v2.0.0.2

- Generated: 2026-07-17 02:21:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `811edf23f958ca0beba7e89d08115dc39790b7986589303bb997d3defa29c89e`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 4 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `lite/templates/admin/entries/overview/entry-list.php:35` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lite/templates/admin/entries/overview/entry-list.php
+++ b/lite/templates/admin/entries/overview/entry-list.php
@@ -35 +35 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo wpforms_render( // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 SSRF — `src/Admin/Challenge.php:733` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Admin/Challenge.php
+++ b/src/Admin/Challenge.php
@@ -733 +733 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post( $url, $data );
```

### 🟡 SSRF — `src/Integrations/PayPalCommerce/Admin/Connect.php:336` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/Integrations/PayPalCommerce/Admin/Connect.php
+++ b/src/Integrations/PayPalCommerce/Admin/Connect.php
@@ -336 +336 @@
+// FIX: wp_http_validate_url( $credentials_response ) + host allowlist before the request
 $credentials_response = wp_remote_post(
```

### 🔵 RCE — `includes/admin/class-settings.php:230` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/class-settings.php
+++ b/includes/admin/class-settings.php
@@ -230 +230 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 				$value = call_user_func( $field['filter'], $value, $id, $field, $value_prev );
```

### ⚪ LFI — `src/Integrations/LiteConnect/LiteConnect.php:181` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Integrations/LiteConnect/LiteConnect.php
+++ b/src/Integrations/LiteConnect/LiteConnect.php
@@ -181 +181 @@
+		// FIX: use an allowlist; validate_file($json) and restrict to a known base dir
 		$json     = file_get_contents( 'php://input' );
```

### ⚪ LFI — `src/Integrations/PayPalCommerce/Api/WebhookRoute.php:178` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Integrations/PayPalCommerce/Api/WebhookRoute.php
+++ b/src/Integrations/PayPalCommerce/Api/WebhookRoute.php
@@ -178 +178 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			$this->payload = file_get_contents( 'php://input' );
```

### ⚪ LFI — `src/Integrations/Square/Api/WebhookRoute.php:177` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Integrations/Square/Api/WebhookRoute.php
+++ b/src/Integrations/Square/Api/WebhookRoute.php
@@ -177 +177 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			$this->payload = file_get_contents( 'php://input' );
```

### ⚪ LFI — `src/Integrations/Stripe/Api/WebhookRoute.php:171` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/Integrations/Stripe/Api/WebhookRoute.php
+++ b/src/Integrations/Stripe/Api/WebhookRoute.php
@@ -171 +171 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			$this->payload = file_get_contents( 'php://input' );
```

## Cross-verified false positives

### ⚫ XSS — `lite/templates/admin/entries/overview/entry-list.php:18` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/templates/admin/entries/overview/entry-list.php
+++ b/lite/templates/admin/entries/overview/entry-list.php
@@ -18 +18 @@
+// FIX: esc_html( $sample_entry_enabled )   /* or esc_attr / wp_kses_post depending on context */
 <div id="wpforms-entries-list" class="wrap wpforms-admin-wrap wpforms-entries-list-upgrade <?php echo $sample_entry_enabled ? esc_attr( 'wpforms-entires-sample-view' ) : ''; ?>">
```

### ⚫ XSS — `lite/templates/admin/entries/overview/entry-list.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/lite/templates/admin/entries/overview/entry-list.php
+++ b/lite/templates/admin/entries/overview/entry-list.php
@@ -20 +20 @@
+	// FIX: esc_html( $sample_entry_enabled )   /* or esc_attr / wp_kses_post depending on context */
 	<div id="wpforms-sample-entry-main-notice" class="wpforms-sample-entry-notice <?php echo $sample_entry_enabled ? esc_attr( 'wpf-no-animate' ) : ''; ?>">
```

### ⚫ XSS — `templates/admin/components/datepicker.php:48` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/components/datepicker.php
+++ b/templates/admin/components/datepicker.php
@@ -48 +48 @@
+		// FIX: esc_html( $field )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<input type="hidden" name="' . esc_attr( $field ) . '" value="' . esc_attr( wp_unslash( $_REQUEST[ $field ] ) ) . '" />';
```

### ⚫ XSS — `templates/admin/payments/single/payment-history.php:41` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path and semgrep did not corroborate a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/admin/payments/single/payment-history.php
+++ b/templates/admin/payments/single/payment-history.php
@@ -41 +41 @@
+				// FIX: esc_html( $is_current )   /* or esc_attr / wp_kses_post depending on context */
 				<tr class="<?php echo $is_current ? sanitize_html_class( 'current' ) : ''; ?>">
```

---

```
======================================
Round Summary

Target:          wpforms-lite
Version:         2.0.0.2
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 4
Root Cause:      echo wpforms_render( // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEs
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
