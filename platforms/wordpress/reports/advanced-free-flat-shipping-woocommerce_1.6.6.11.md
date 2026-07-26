# Vulnerability Scan Report — `advanced-free-flat-shipping-woocommerce` v1.6.6.11

- Generated: 2026-07-26 03:00:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bbfc6c50d1ee50b5fdf8c1c2a8522c4b88eac5f2a7527a819c9c3d57d0ad1740`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 6 |

## Cross-verified false positives

### ⚫ XSS — `admin/class-extended-flat-rate-shipping-woocommerce-list-shipping-method.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-extended-flat-rate-shipping-woocommerce-list-shipping-method.php
+++ b/admin/class-extended-flat-rate-shipping-woocommerce-list-shipping-method.php
@@ -49 +49 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class=" px-3 text-light d-flex align-items-center  border-left border-right  <?php echo ($this->active_tab == $this->this_tab ? 'bg-primary' : 'bg-secondary'); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field(wp_unslash($_GET['page'] ?? '')).'&tab='.$this->this_tab ) ); ?>">
```

### ⚫ XSS — `admin/custom-group/class-custom-groups-list.php:49` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/custom-group/class-custom-groups-list.php
+++ b/admin/custom-group/class-custom-groups-list.php
@@ -49 +49 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class=" px-3 text-light d-flex align-items-center  border-left border-right  <?php echo ($this->active_tab == $this->this_tab ? 'bg-primary' : 'bg-secondary'); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field(wp_unslash($_GET['page'] ?? '')).'&tab='.$this->this_tab ) ); ?>">
```

### ⚫ XSS — `admin/custom-group/partials/addCustomGroup.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/custom-group/partials/addCustomGroup.php
+++ b/admin/custom-group/partials/addCustomGroup.php
@@ -11 +11 @@
+        // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
         <strong class="h5 text-light"><?php echo isset($_GET['action']) && $_GET['action'] === 'edit' ?  esc_html__('Edit Virtual Category','advanced-free-flat-shipping-woocommerce') : esc_html__('Add New Virtual Category','advanced-free-flat-shipping-woocommerce'); ?></strong>
```

### ⚫ XSS — `admin/package-manager/class-custom-package-list.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/package-manager/class-custom-package-list.php
+++ b/admin/package-manager/class-custom-package-list.php
@@ -50 +50 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class=" px-3 text-light d-flex align-items-center  border-left border-right  <?php echo ($this->active_tab == $this->this_tab ? 'bg-primary' : 'bg-secondary'); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field(wp_unslash($_GET['page'] ?? '')).'&tab='.$this->this_tab ) ); ?>" title="this allows you to divide your order into multiple shipping packages and you can give multiple shipping option for each shipping package.">
```

### ⚫ XSS — `admin/package-manager/partials/addPackage.php:8` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/package-manager/partials/addPackage.php
+++ b/admin/package-manager/partials/addPackage.php
@@ -8 +8 @@
+        // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
         <strong class="h5 text-light"><?php echo isset($_GET['action']) && $_GET['action'] === 'edit' ?  esc_html__('Edit Package','advanced-free-flat-shipping-woocommerce') : esc_html__('Add New Package','advanced-free-flat-shipping-woocommerce'); ?></strong>
```

### ⚫ XSS — `admin/partials/addShippingMethod.php:11` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/addShippingMethod.php
+++ b/admin/partials/addShippingMethod.php
@@ -11 +11 @@
+        // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
         <strong class="h5 text-light"><?php echo isset($_GET['action']) && $_GET['action'] === 'edit' ?  esc_html__('Edit shipping method','advanced-free-flat-shipping-woocommerce') : esc_html__('Add new shipping method','advanced-free-flat-shipping-woocommerce'); ?></strong>
```

---

```
======================================
Round Summary

Target:          advanced-free-flat-shipping-woocommerce
Version:         1.6.6.11
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 6
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
