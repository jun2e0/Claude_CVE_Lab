# Vulnerability Scan Report — `stock-exporter-for-woocommerce` v1.5

- Generated: 2026-08-25 10:21:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1f630e3fa2c214c518d78f167afe3d267bb0f4bb244b2ffdfa6cfc08ca1f7fca`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `woocommerce-stock-exporter.php:371` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/woocommerce-stock-exporter.php
+++ b/woocommerce-stock-exporter.php
@@ -371 +371 @@
+							// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 							update_option( 'woocoomerce_stock_export', $_POST ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
```

## Cross-verified false positives

### ⚫ XSS — `woocommerce-stock-exporter.php:816` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocommerce-stock-exporter.php
+++ b/woocommerce-stock-exporter.php
@@ -816 +816 @@
+										// FIX: esc_html( $_POST['woocoomerce_stock_export_fields'] )   /* or esc_attr / wp_kses_post depending on context */
 										<th scope="col" class="column-header column-header-<?php echo esc_attr( sanitize_text_field( wp_unslash( $_POST['woocoomerce_stock_export_fields'][ $index ] ) ) ); ?>"><?php echo $value; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></th>
```

### ⚫ XSS — `woocommerce-stock-exporter.php:833` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/woocommerce-stock-exporter.php
+++ b/woocommerce-stock-exporter.php
@@ -833 +833 @@
+											// FIX: esc_html( $_POST['woocoomerce_stock_export_fields'] )   /* or esc_attr / wp_kses_post depending on context */
 											<td class="column-value column-value-<?php echo esc_attr( sanitize_text_field( wp_unslash( $_POST['woocoomerce_stock_export_fields'][ $index ] ) ) ); ?>"><?php echo $value; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td>
```

---

```
======================================
Round Summary

Target:          stock-exporter-for-woocommerce
Version:         1.5
Finding:         options_write via update_option
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      update_option( 'woocoomerce_stock_export', $_POST ); // phpcs:ignore WordPress.S
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
