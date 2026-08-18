# Vulnerability Scan Report — `recurio` v1.1.4

- Generated: 2026-08-18 02:31:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4cc07398c3aaaabe35bf201b631c8a7b3879c94c9d86f405b4e3749eb575678d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟣 authz_review | 2 |
| 🟢 likely_true_positive_dataflow | 5 |
| 🟣 authz_review | 2 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 OPTIONS_WRITE — `includes/api/Settings.php:385` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/api/Settings.php
+++ b/includes/api/Settings.php
@@ -385 +385 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'recurio_settings', $settings );
```

### 🟢 XSS — `includes/integrations/class-variable-subscriptions.php:105` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/integrations/class-variable-subscriptions.php
+++ b/includes/integrations/class-variable-subscriptions.php
@@ -105 +105 @@
+// FIX: esc_html( $parent_enabled )   /* or esc_attr / wp_kses_post depending on context */
 <div class="recurio-variation-subscription-settings <?php echo $parent_enabled ? '' : 'recurio-hidden'; ?>">
```

### 🟢 XSS — `includes/integrations/class-variable-subscriptions.php:117` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/integrations/class-variable-subscriptions.php
+++ b/includes/integrations/class-variable-subscriptions.php
@@ -117 +117 @@
+// FIX: esc_html( $override_settings )   /* or esc_attr / wp_kses_post depending on context */
 <div class="recurio-variation-subscription-options <?php echo $override_settings ? '' : 'recurio-hidden'; ?>">
```

### 🟢 XSS — `includes/integrations/class-variable-subscriptions.php:162` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/integrations/class-variable-subscriptions.php
+++ b/includes/integrations/class-variable-subscriptions.php
@@ -162 +162 @@
+// FIX: esc_html( $use_custom_period )   /* or esc_attr / wp_kses_post depending on context */
 <div class="recurio-variation-standard-period form-row form-row-full <?php echo $use_custom_period ? 'recurio-hidden' : ''; ?>">
```

### 🟢 XSS — `includes/integrations/class-variable-subscriptions.php:184` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/integrations/class-variable-subscriptions.php
+++ b/includes/integrations/class-variable-subscriptions.php
@@ -184 +184 @@
+// FIX: esc_html( $use_custom_period )   /* or esc_attr / wp_kses_post depending on context */
 <div class="recurio-variation-custom-period-fields form-row form-row-full <?php echo $use_custom_period ? '' : 'recurio-hidden'; ?>">
```

### ⚪ XSS — `includes/integrations/class-woocommerce-product.php:250` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/integrations/class-woocommerce-product.php
+++ b/includes/integrations/class-woocommerce-product.php
@@ -250 +250 @@
+					// FIX: esc_html( $is_pro_licensed )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="recurio-standard-period <?php echo ( $is_pro_licensed && $use_custom_period ) ? 'recurio-hidden' : ''; ?>">
```

### ⚪ XSS — `includes/integrations/class-woocommerce-product.php:284` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/integrations/class-woocommerce-product.php
+++ b/includes/integrations/class-woocommerce-product.php
@@ -284 +284 @@
+						// FIX: esc_html( $use_custom_period )   /* or esc_attr / wp_kses_post depending on context */
 						<div class="recurio-custom-period <?php echo $use_custom_period ? '' : 'recurio-hidden'; ?>">
```

### ⚪ XSS — `includes/integrations/class-woocommerce-product.php:433` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/integrations/class-woocommerce-product.php
+++ b/includes/integrations/class-woocommerce-product.php
@@ -433 +433 @@
+					// FIX: esc_html( $allow_one_time )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="recurio-subscribe-save-options <?php echo $allow_one_time ? '' : 'recurio-hidden'; ?>">
```

### ⚪ XSS — `includes/integrations/class-woocommerce-product.php:483` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/integrations/class-woocommerce-product.php
+++ b/includes/integrations/class-woocommerce-product.php
@@ -483 +483 @@
+					// FIX: esc_html( $show_badge )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="recurio-badge-options <?php echo $show_badge ? '' : 'recurio-hidden'; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/class-pro-manager.php:93` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:recurio_dismiss_upgrade_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss_upgrade_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/integrations/class-woocommerce.php:96` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:recurio_get_subscription_variations`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler ajax_get_subscription_variations() reads/renders post content or meta (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['recurio_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/frontend/Customer_Portal.php:597` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_skip_subscription is [PUBLIC | HIGH] with guard=recurio_portal_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/frontend/Customer_Portal.php:778` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `direct SQL write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_update_payment_method is [PUBLIC | HIGH] with guard=recurio_portal_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/core/class-pro-manager.php:118` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ajax_dismiss_upgrade_notice is [ANY-LOGGED-IN? | HIGH] with guard=recurio_dismiss_notice and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/integrations/class-woocommerce-product.php:445` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/integrations/class-woocommerce-product.php
+++ b/includes/integrations/class-woocommerce-product.php
@@ -445 +445 @@
+							// FIX: esc_html( $discount_value )   /* or esc_attr / wp_kses_post depending on context */
 							<input type="number" class="short" name="_recurio_subscription_discount_value" id="_recurio_subscription_discount_value" value="<?php echo esc_attr( $discount_value ); ?>" placeholder="0" min="0" step="0.01" />
```

---

```
======================================
Round Summary

Target:          recurio
Version:         1.1.4
Finding:         options_write via update_option
Status:          likely_true_positive_dataflow
Candidates:      14  FalsePositives(x-verified): 1
Root Cause:      update_option( 'recurio_settings', $settings );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
