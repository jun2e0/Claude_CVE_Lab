# Vulnerability Scan Report — `conditional-discount-rule-for-woocommerce` v1.9.39.41

- Generated: 2026-09-17 13:35:52Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `26e6edc1fd0a8fad64ae9b881db0d5cd80d8dc9f7300fd0e9863506ba05d2f66`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `admin/class-analytics.php:88` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-analytics.php
+++ b/admin/class-analytics.php
@@ -88 +88 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option($this->enable_tracking, $enable);
```

## Cross-verified false positives

### ⚫ XSS — `admin/class-conditional-discount-rule-woocommerce-list-discount-rules.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-conditional-discount-rule-woocommerce-list-discount-rules.php
+++ b/admin/class-conditional-discount-rule-woocommerce-list-discount-rules.php
@@ -49 +49 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class=" px-3 text-light d-flex align-items-center  border-left border-right  <?php echo ($this->active_tab == $this->this_tab ? 'bg-primary' : 'bg-secondary'); ?>" href="<?php echo esc_url(admin_url( 'admin.php?page='.sanitize_text_field($_GET['page']).'&tab='.$this->this_tab )); ?>">
```

### ⚫ XSS — `admin/coupons-template/class-conditional-discount-rule-woocommerce-future-coupon-lists.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/coupons-template/class-conditional-discount-rule-woocommerce-future-coupon-lists.php
+++ b/admin/coupons-template/class-conditional-discount-rule-woocommerce-future-coupon-lists.php
@@ -49 +49 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class=" px-3 text-light d-flex align-items-center  border-left border-right  <?php echo ($this->active_tab == $this->this_tab ? 'bg-primary' : 'bg-secondary'); ?>" href="<?php echo esc_url(admin_url( 'admin.php?page='.sanitize_text_field($_GET['page']).'&tab='.$this->this_tab )); ?>">
```

### ⚫ XSS — `admin/partials/addDiscountRule.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/addDiscountRule.php
+++ b/admin/partials/addDiscountRule.php
@@ -8 +8 @@
+        // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
         <strong class="h5 text-light"><?php echo isset($_GET['action']) && $_GET['action'] === 'edit' ?  esc_html__('Edit discount', 'conditional-discount-rule-woocommerce') : esc_html__('Add new discount', 'conditional-discount-rule-woocommerce'); ?></strong>
```

---

```
======================================
Round Summary

Target:          conditional-discount-rule-for-woocommerce
Version:         1.9.39.41
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      update_option($this->enable_tracking, $enable);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
