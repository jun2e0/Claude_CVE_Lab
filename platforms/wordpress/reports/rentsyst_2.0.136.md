# Vulnerability Scan Report — `rentsyst` v2.0.136

- Generated: 2026-08-23 06:03:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e245d2eac89815f3ea2d0fe77249f5dbabeb07e0d6ed84fffd6bd1f0c1db56a8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 14 |
| 🟢 likely_true_positive_dataflow | 6 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-rentsyst-admin.php:108` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-rentsyst-admin.php
+++ b/admin/class-rentsyst-admin.php
@@ -108 +108 @@
+			// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 			echo Rentsyst_BookingWidget::widget($settings);
```

### 🟠 OPTIONS_WRITE — `admin/controllers/Rentsyst_RentsystController.php:102` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/controllers/Rentsyst_RentsystController.php
+++ b/admin/controllers/Rentsyst_RentsystController.php
@@ -102 +102 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option('rentsyst_booking_vehicle_params', $params);
```

### 🟡 LFI — `admin/class-rentsyst-admin.php:213` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-rentsyst-admin.php
+++ b/admin/class-rentsyst-admin.php
@@ -213 +213 @@
+// FIX: use an allowlist; validate_file($controllerName) and restrict to a known base dir
 require_once plugin_dir_path( __FILE__ ) . 'controllers/' . $controllerName . '.php';
```

### 🟢 XSS — `admin/components/Rentsyst_Filter_Widget.php:24` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/components/Rentsyst_Filter_Widget.php
+++ b/admin/components/Rentsyst_Filter_Widget.php
@@ -24 +24 @@
+// FIX: esc_html( $args['before_widget'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $args['before_widget'];
```

### 🟢 XSS — `admin/components/Rentsyst_Filter_Widget.php:32` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/components/Rentsyst_Filter_Widget.php
+++ b/admin/components/Rentsyst_Filter_Widget.php
@@ -32 +32 @@
+// FIX: esc_html( $args['after_widget'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $args['after_widget'];
```

### 🟢 XSS — `admin/components/Rentsyst_FormSearch_Widget.php:48` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/components/Rentsyst_FormSearch_Widget.php
+++ b/admin/components/Rentsyst_FormSearch_Widget.php
@@ -48 +48 @@
+// FIX: esc_html( $args['before_widget'] )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $args['before_widget']; ?>
```

### 🟢 XSS — `admin/components/Rentsyst_FormSearch_Widget.php:62` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/components/Rentsyst_FormSearch_Widget.php
+++ b/admin/components/Rentsyst_FormSearch_Widget.php
@@ -62 +62 @@
+// FIX: esc_html( $args['after_widget'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $args['after_widget'];
```

### 🟢 XSS — `admin/components/Rentsyst_Widget.php:25` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/components/Rentsyst_Widget.php
+++ b/admin/components/Rentsyst_Widget.php
@@ -25 +25 @@
+// FIX: esc_html( $args['before_widget'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $args['before_widget'];
```

### 🟢 XSS — `admin/components/Rentsyst_Widget.php:31` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $args)]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/components/Rentsyst_Widget.php
+++ b/admin/components/Rentsyst_Widget.php
@@ -31 +31 @@
+// FIX: esc_html( $args['after_widget'] )   /* or esc_attr / wp_kses_post depending on context */
 echo $args['after_widget'];
```

### 🔵 XSS — `admin/Rentsyst_Admin.php:119` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/Rentsyst_Admin.php
+++ b/admin/Rentsyst_Admin.php
@@ -119 +119 @@
+			// FIX: esc_html( $settings )   /* or esc_attr / wp_kses_post depending on context */
 			echo Rentsyst_BookingWidget::widget($settings);
```

### 🔵 OPTIONS_WRITE — `includes/Rentsyst_PluginSettings.php:72` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/Rentsyst_PluginSettings.php
+++ b/includes/Rentsyst_PluginSettings.php
@@ -72 +72 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option($optionName, sanitize_text_field($_REQUEST[$setting]));
```

### ⚪ XSS — `public/partials/filter.php:14` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/public/partials/filter.php
+++ b/public/partials/filter.php
@@ -14 +14 @@
+            // FIX: esc_html( $rs_filter )   /* or esc_attr / wp_kses_post depending on context */
             <div class="filter js_filter price-filter <?= $rs_filter && !isset($rs_filter['price']) ? '' : 'is-open'; ?>">
```

### ⚪ XSS — `site/partials/filter.php:15` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `short_echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/site/partials/filter.php
+++ b/site/partials/filter.php
@@ -15 +15 @@
+            // FIX: esc_html( $rs_filter )   /* or esc_attr / wp_kses_post depending on context */
             <div class="filter js_filter price-filter <?= $rs_filter && !isset($rs_filter['price']) ? '' : 'is-open'; ?>">
```

### 🔶 XSS — `public/partials/filter.php:13` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/filter.php:56` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=rentsyst-filter-reset)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/content-vehicle.php:8` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/rentsyst-catalog-item.php:10` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/templates/single-vehicle.php:10` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `site/templates/rentsyst-catalog-item.php:14` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/Rentsyst_Admin.php:119` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `admin/class-rentsyst-admin.php:108` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=ADMIN,FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `public/partials/filter.php:14` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/controllers/Rentsyst_RentsystController.php:102` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=rentsyst_booking_vehicle_params, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/controllers/Rentsyst_RentsystController.php:129` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from SLASHED-REQUEST reaches a maybe_unserialize store (key=rentsyst_auth, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Rentsyst_PluginSettings.php:72` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Rentsyst_PluginSettings.php:111` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/Rentsyst_PluginSettings.php:123` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=None, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/pages/orders.php:20` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/pages/orders.php
+++ b/admin/pages/orders.php
@@ -20 +20 @@
+		// FIX: esc_html( $_REQUEST['page'] )   /* or esc_attr / wp_kses_post depending on context */
 		<input type="hidden" name="page" value="<?php echo esc_attr( $_REQUEST['page'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          rentsyst
Version:         2.0.136
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      27  FalsePositives(x-verified): 1
Root Cause:      echo Rentsyst_BookingWidget::widget($settings);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
