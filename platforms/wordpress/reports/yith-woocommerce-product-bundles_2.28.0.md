# Vulnerability Scan Report — `yith-woocommerce-product-bundles` v2.28.0

- Generated: 2026-09-01 04:28:10Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `655b5a1257dc2f217f2ffa158e6bca3f5bc048e1aa4fd67ac696f408e755698a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 5 |
| 🔶 axis_review | 6 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 19 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/functions.yith-wcpb.php:133` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/functions.yith-wcpb.php
+++ b/includes/functions.yith-wcpb.php
@@ -133 +133 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo apply_filters( 'yith_wcpb_wc_dropdown_variation_attribute_options_html', $html, $args ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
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

### 🟡 XSS — `views/admin/select-product-box-products.php:67` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/select-product-box-products.php
+++ b/views/admin/select-product-box-products.php
@@ -67 +67 @@
+// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 <td class="column-image"><?php echo $product->get_image( 'thumbnail' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td>
```

### 🟡 XSS — `views/admin/select-product-box-products.php:79` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/views/admin/select-product-box-products.php
+++ b/views/admin/select-product-box-products.php
@@ -79 +79 @@
+// FIX: esc_html( $product )   /* or esc_attr / wp_kses_post depending on context */
 <td class="column-price"><?php echo $product->get_price_html(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></td>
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

### 🔶 PHP_OBJECT_INJECTION — `includes/compatibility/class.yith-wcpb-wpml-compatibility.php:76` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/objects/class.yith-wc-product-bundle.php:206` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=_price, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `plugin-fw/includes/class-yit-metabox.php:462` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `plugin-fw/includes/class-yith-bh-onboarding.php:100` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `plugin-fw/includes/class-yith-system-status.php:678` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yith-plugin-fw-system-status-tls-version, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `plugin-fw/includes/class-yith-system-status.php:717` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=yith-plugin-fw-system-status-output-ip, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ RCE — `plugin-fw/includes/class-yit-metabox.php:449` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/plugin-fw/includes/class-yit-metabox.php
+++ b/plugin-fw/includes/class-yit-metabox.php
@@ -449 +449 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $elements_value[ $key ] ) + allowlist
 $elements_value[ $key ][ $element['id'] ] = call_user_func( $element['yith-sanitize-callback'], $elements_value[ $key ][ $element['id'] ] );
```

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

### ⚫ XSS — `views/admin/bundled-item.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/admin/bundled-item.php
+++ b/views/admin/bundled-item.php
@@ -37 +37 @@
+// FIX: esc_html( $open_closed )   /* or esc_attr / wp_kses_post depending on context */
 <div class="yith-wcpb-bundled-item wc-metabox <?php echo esc_attr( $open_closed ); ?>" rel="<?php echo esc_attr( $metabox_id ); ?>" data-product-id="<?php echo esc_attr( $product_id ); ?>">
```

---

```
======================================
Round Summary

Target:          yith-woocommerce-product-bundles
Version:         2.28.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      16  FalsePositives(x-verified): 3
Root Cause:      echo apply_filters( 'yith_wcpb_wc_dropdown_variation_attribute_options_html', $h
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
