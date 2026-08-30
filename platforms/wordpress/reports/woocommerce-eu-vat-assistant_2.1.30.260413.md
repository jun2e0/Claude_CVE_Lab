# Vulnerability Scan Report — `woocommerce-eu-vat-assistant` v2.1.30.260413

- Generated: 2026-08-30 02:31:58Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1ade12359a579bdf05ab277678fc2b546f1573de2b56e64e3fad2550b3216dfd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 4 |
| 🟢 likely_true_positive_dataflow | 4 |
| ⚪ needs_review | 15 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 RCE — `src/embedded-framework/wc-aelia-foundation-classes-embedded/src/lib/classes/base/plugin/aelia-plugin.php:942` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches call_user_func with no sanitizer/guard on the path. Dataflow: RCE candidate via dataflow [multi-hop]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/src/embedded-framework/wc-aelia-foundation-classes-embedded/src/lib/classes/base/plugin/aelia-plugin.php
+++ b/src/embedded-framework/wc-aelia-foundation-classes-embedded/src/lib/classes/base/plugin/aelia-plugin.php
@@ -942 +942 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $result ) + allowlist
 			$result = call_user_func($callback);
```

### 🟢 PLUGIN_INSTALL — `src/embedded-framework/wc-aelia-foundation-classes-embedded/src/lib/classes/install/aelia-wc-requirementscheck.php:752` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/src/embedded-framework/wc-aelia-foundation-classes-embedded/src/lib/classes/install/aelia-wc-requirementscheck.php
+++ b/src/embedded-framework/wc-aelia-foundation-classes-embedded/src/lib/classes/install/aelia-wc-requirementscheck.php
@@ -752 +752 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activation_result = $this->activate_plugin($plugin_info['name']);
```

### 🟢 PLUGIN_INSTALL — `src/embedded-framework/wc-aelia-foundation-classes-embedded/src/lib/classes/install/aelia-wc-requirementscheck.php:783` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/src/embedded-framework/wc-aelia-foundation-classes-embedded/src/lib/classes/install/aelia-wc-requirementscheck.php
+++ b/src/embedded-framework/wc-aelia-foundation-classes-embedded/src/lib/classes/install/aelia-wc-requirementscheck.php
@@ -783 +783 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activation_result = $this->activate_plugin($plugin_info['name']);
```

### 🟢 PLUGIN_INSTALL — `src/lib/classes/install/aelia-wc-requirementscheck.php:752` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/src/lib/classes/install/aelia-wc-requirementscheck.php
+++ b/src/lib/classes/install/aelia-wc-requirementscheck.php
@@ -752 +752 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activation_result = $this->activate_plugin($plugin_info['name']);
```

### 🟢 PLUGIN_INSTALL — `src/lib/classes/install/aelia-wc-requirementscheck.php:783` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/src/lib/classes/install/aelia-wc-requirementscheck.php
+++ b/src/lib/classes/install/aelia-wc-requirementscheck.php
@@ -783 +783 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 $activation_result = $this->activate_plugin($plugin_info['name']);
```

### ⚪ XSS — `src/views/admin/reports/eu-vat-report-header.php:70` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/eu-vat-report-header.php
+++ b/src/views/admin/reports/eu-vat-report-header.php
@@ -70 +70 @@
+								 // FIX: esc_html( $tax_type )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($tax_type === Definitions::TAX_MOSS_ONLY) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/eu-vat-report-header.php:79` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/eu-vat-report-header.php
+++ b/src/views/admin/reports/eu-vat-report-header.php
@@ -79 +79 @@
+								 // FIX: esc_html( $tax_type )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($tax_type === Definitions::TAX_NON_MOSS_ONLY) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/eu-vat-report-header.php:88` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/eu-vat-report-header.php
+++ b/src/views/admin/reports/eu-vat-report-header.php
@@ -88 +88 @@
+								 // FIX: esc_html( $tax_type )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($tax_type === Definitions::TAX_ALL) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/eu-vat-report-header.php:156` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/eu-vat-report-header.php
+++ b/src/views/admin/reports/eu-vat-report-header.php
@@ -156 +156 @@
+								 // FIX: esc_html( $exchange_rates_type )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($exchange_rates_type === Definitions::FX_SAVED_WITH_ORDER) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/eu-vat-report-header.php:165` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/eu-vat-report-header.php
+++ b/src/views/admin/reports/eu-vat-report-header.php
@@ -165 +165 @@
+								 // FIX: esc_html( $exchange_rates_type )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($exchange_rates_type === Definitions::FX_ECB_FOR_QUARTER) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/eu-vat-report-header.php:234` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/eu-vat-report-header.php
+++ b/src/views/admin/reports/eu-vat-report-header.php
@@ -234 +234 @@
+								 // FIX: esc_html( $refunds_period )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($refunds_period === Definitions::REFUNDS_FOR_ORDERS_IN_PERIOD) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/eu-vat-report-header.php:245` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/eu-vat-report-header.php
+++ b/src/views/admin/reports/eu-vat-report-header.php
@@ -245 +245 @@
+								 // FIX: esc_html( $refunds_period )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($refunds_period === Definitions::REFUNDS_IN_PERIOD) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/eu-vat-report-header.php:309` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/eu-vat-report-header.php
+++ b/src/views/admin/reports/eu-vat-report-header.php
@@ -309 +309 @@
+								 // FIX: esc_html( $include_refunded_orders )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($include_refunded_orders === Definitions::NO) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/eu-vat-report-header.php:320` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/eu-vat-report-header.php
+++ b/src/views/admin/reports/eu-vat-report-header.php
@@ -320 +320 @@
+								 // FIX: esc_html( $include_refunded_orders )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($include_refunded_orders === Definitions::YES) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/sales-summary-report-header.php:81` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/sales-summary-report-header.php
+++ b/src/views/admin/reports/sales-summary-report-header.php
@@ -81 +81 @@
+								 // FIX: esc_html( $exchange_rates_type )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($exchange_rates_type === Definitions::FX_SAVED_WITH_ORDER) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/sales-summary-report-header.php:90` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/sales-summary-report-header.php
+++ b/src/views/admin/reports/sales-summary-report-header.php
@@ -90 +90 @@
+								 // FIX: esc_html( $exchange_rates_type )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($exchange_rates_type === Definitions::FX_ECB_FOR_QUARTER) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/sales-summary-report-header.php:159` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/sales-summary-report-header.php
+++ b/src/views/admin/reports/sales-summary-report-header.php
@@ -159 +159 @@
+								 // FIX: esc_html( $refunds_period )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($refunds_period === Definitions::REFUNDS_FOR_ORDERS_IN_PERIOD) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/sales-summary-report-header.php:170` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/sales-summary-report-header.php
+++ b/src/views/admin/reports/sales-summary-report-header.php
@@ -170 +170 @@
+								 // FIX: esc_html( $refunds_period )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($refunds_period === Definitions::REFUNDS_IN_PERIOD) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/sales-summary-report-header.php:234` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/sales-summary-report-header.php
+++ b/src/views/admin/reports/sales-summary-report-header.php
@@ -234 +234 @@
+								 // FIX: esc_html( $include_refunded_orders )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($include_refunded_orders === Definitions::NO) { echo 'checked="checked"'; } ?> />
```

### ⚪ XSS — `src/views/admin/reports/sales-summary-report-header.php:245` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/sales-summary-report-header.php
+++ b/src/views/admin/reports/sales-summary-report-header.php
@@ -245 +245 @@
+								 // FIX: esc_html( $include_refunded_orders )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($include_refunded_orders === Definitions::YES) { echo 'checked="checked"'; } ?> />
```

### 🔶 PHP_OBJECT_INJECTION — `src/embedded-framework/wc-aelia-foundation-classes-embedded/src/lib/classes/install/aelia-upgrade-handler.php:93` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/lib/classes/integration/admin/products_integration.php:149` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/lib/classes/integration/admin/products_integration.php:191` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `src/lib/classes/integration/vat_number_validation/validators/eu_vat_number_validator.php:133` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=VIES_WSDL, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/views/admin/reports/sales-report-header.php:79` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/sales-report-header.php
+++ b/src/views/admin/reports/sales-report-header.php
@@ -79 +79 @@
+								 // FIX: esc_html( $exchange_rates_type )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($exchange_rates_type === Definitions::FX_SAVED_WITH_ORDER) { echo 'checked="checked"'; } ?> />
```

### ⚫ XSS — `src/views/admin/reports/sales-report-header.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/views/admin/reports/sales-report-header.php
+++ b/src/views/admin/reports/sales-report-header.php
@@ -88 +88 @@
+								 // FIX: esc_html( $exchange_rates_type )   /* or esc_attr / wp_kses_post depending on context */
 								 <?php if($exchange_rates_type === Definitions::FX_ECB_FOR_QUARTER) { echo 'checked="checked"'; } ?> />
```

---

```
======================================
Round Summary

Target:          woocommerce-eu-vat-assistant
Version:         2.1.30.260413
Finding:         rce via call_user_func
Status:          likely_true_positive
Candidates:      24  FalsePositives(x-verified): 2
Root Cause:      $result = call_user_func($callback);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
