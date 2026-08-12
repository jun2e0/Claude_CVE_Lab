# Vulnerability Scan Report — `live-sales-notifications-for-woocommerce` v2.3.69

- Generated: 2026-08-12 06:18:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `c000aa9cb38d1b4aefdd2af6ef0f0d62b09e89de36e2d7926533ae06a8ef8d77`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 8 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `admin/class-analytics.php:78` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/class-analytics.php
+++ b/admin/class-analytics.php
@@ -78 +78 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option($this->enable_tracking, $enable);
```

## Cross-verified false positives

### ⚫ XSS — `admin/class-order-tag-promotion.php:47` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-order-tag-promotion.php
+++ b/admin/class-order-tag-promotion.php
@@ -47 +47 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class="  <?php echo ($this->active_tab == $this->this_tab ? 'active' : ''); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field($_GET['page']).'&tab='.$this->this_tab ) ); ?>">
```

### ⚫ XSS — `admin/class-pisol-sales-notification-control.php:89` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-pisol-sales-notification-control.php
+++ b/admin/class-pisol-sales-notification-control.php
@@ -89 +89 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class="   <?php echo ($this->active_tab == $this->this_tab ? 'active' : ''); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field($_GET['page']).'&tab='.$this->this_tab ) ); ?>">
```

### ⚫ XSS — `admin/class-pisol-sales-notification-design.php:191` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-pisol-sales-notification-design.php
+++ b/admin/class-pisol-sales-notification-design.php
@@ -191 +191 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class="  <?php echo ($this->active_tab == $this->this_tab ? 'active' : ''); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field($_GET['page']).'&tab='.$this->this_tab ) ); ?>">
```

### ⚫ XSS — `admin/class-pisol-sales-notification-option.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-pisol-sales-notification-option.php
+++ b/admin/class-pisol-sales-notification-option.php
@@ -107 +107 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class="  <?php echo ($this->active_tab == $this->this_tab ? 'active' : ''); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field($_GET['page']).'&tab='.$this->this_tab ) ); ?>">
```

### ⚫ XSS — `admin/class-pisol-sales-notification-product.php:82` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-pisol-sales-notification-product.php
+++ b/admin/class-pisol-sales-notification-product.php
@@ -82 +82 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class=" <?php echo ($this->active_tab == $this->this_tab ? 'active' : ''); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field($_GET['page']).'&tab='.$this->this_tab ) ); ?>">
```

### ⚫ XSS — `admin/class-pisol-sales-notification-text.php:172` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-pisol-sales-notification-text.php
+++ b/admin/class-pisol-sales-notification-text.php
@@ -172 +172 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class=" <?php echo ($this->active_tab == $this->this_tab ? 'active' : ''); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field(wp_unslash($_GET['page'])).'&tab='.$this->this_tab ) ); ?>">
```

### ⚫ XSS — `admin/class-pisol-sales-notification-translate.php:68` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-pisol-sales-notification-translate.php
+++ b/admin/class-pisol-sales-notification-translate.php
@@ -68 +68 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class=" <?php echo ($this->active_tab == $this->this_tab ? 'active' : ''); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field($_GET['page']).'&tab='.$this->this_tab ) ); ?>">
```

### ⚫ XSS — `admin/plugins.php:59` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/plugins.php
+++ b/admin/plugins.php
@@ -59 +59 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class="  <?php echo ($this->active_tab == $this->this_tab ? 'active' : ''); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field(wp_unslash($_GET['page'] ?? '')).'&tab='.$this->this_tab ) ); ?>">
```

---

```
======================================
Round Summary

Target:          live-sales-notifications-for-woocommerce
Version:         2.3.69
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 8
Root Cause:      update_option($this->enable_tracking, $enable);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
