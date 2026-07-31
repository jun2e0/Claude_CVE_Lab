# Vulnerability Scan Report — `flexible-shipping` v6.10.0

- Generated: 2026-07-31 03:06:38Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc31033f2c399698967c8a51a300e99ef0f28556d2d9c035185b5fc409c19b0c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 2 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `classes/table-rate/shipping-method.php:364` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/table-rate/shipping-method.php
+++ b/classes/table-rate/shipping-method.php
@@ -364 +364 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( $this->shipping_method_order_option, $method_order );
```

### 🟢 OPTIONS_WRITE — `classes/table-rate/shipping-method.php:382` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/classes/table-rate/shipping-method.php
+++ b/classes/table-rate/shipping-method.php
@@ -382 +382 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $this->shipping_methods_option, $imported_shipping_methods );
```

### 🟢 OPTIONS_WRITE — `src/WPDesk/FS/Onboarding/TableRate/FinishOption.php:54` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $option_value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/src/WPDesk/FS/Onboarding/TableRate/FinishOption.php
+++ b/src/WPDesk/FS/Onboarding/TableRate/FinishOption.php
@@ -54 +54 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 return update_option( self::OPTION_NAME, $options );
```

## Cross-verified false positives

### ⚫ XSS — `classes/table-rate/views/html-shipping-settings-info-description.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/classes/table-rate/views/html-shipping-settings-info-description.php
+++ b/classes/table-rate/views/html-shipping-settings-info-description.php
@@ -22 +22 @@
+				// FIX: esc_html( $metabox )   /* or esc_attr / wp_kses_post depending on context */
 				<div class="content"><?php echo $metabox->get_body(); // phpcs:ignore ?></div>
```

### ⚫ XSS — `classes/table-rate/views/html-shipping-method-settings.php:108` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/table-rate/views/html-shipping-method-settings.php
+++ b/classes/table-rate/views/html-shipping-method-settings.php
@@ -108 +108 @@
+								       // FIX: esc_html( $_GET['instance_id'] )   /* or esc_attr / wp_kses_post depending on context */
 								       data-instance-id="<?php echo esc_attr( isset( $_GET['instance_id'] ) ? sanitize_key( $_GET['instance_id'] ) : '1' ); ?>"
```

### ⚫ XSS — `classes/table-rate/views/html-shipping-method-settings.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/classes/table-rate/views/html-shipping-method-settings.php
+++ b/classes/table-rate/views/html-shipping-method-settings.php
@@ -164 +164 @@
+			// FIX: esc_html( $_GET['instance_id'] )   /* or esc_attr / wp_kses_post depending on context */
 			var empty_url = '<?php echo add_query_arg( 'methods_id', '', add_query_arg( 'action', 'delete', admin_url( 'admin.php?page=wc-settings&tab=shipping&instance_id=' . sanitize_key( $_GET['instance_id'] ) ) ) ); // phpcs:ignore ?>';
```

---

```
======================================
Round Summary

Target:          flexible-shipping
Version:         6.10.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      update_option( $this->shipping_method_order_option, $method_order );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
