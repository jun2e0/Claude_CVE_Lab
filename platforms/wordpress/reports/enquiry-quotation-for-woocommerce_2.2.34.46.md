# Vulnerability Scan Report — `enquiry-quotation-for-woocommerce` v2.2.34.46

- Generated: 2026-07-25 09:55:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `5f357a30340715858716cd4a74c714be69330263376317557c4c7d69a1f22378`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ XSS — `admin/class-eqw-cart.php:81` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-eqw-cart.php
+++ b/admin/class-eqw-cart.php
@@ -81 +81 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class="hide-pro px-3 text-light d-flex align-items-center  border-left border-right  <?php echo ($this->active_tab == $this->this_tab ? 'bg-primary' : 'bg-secondary'); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page='.sanitize_text_field($_GET['page']).'&tab='.$this->this_tab ) ); ?>">
```

### ⚫ XSS — `admin/class-telegram-options.php:72` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-telegram-options.php
+++ b/admin/class-telegram-options.php
@@ -72 +72 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         <a class="hide-pro px-3 text-light d-flex align-items-center border-left border-right <?php echo ($this->active_tab == $this->this_tab ? 'bg-primary' : 'bg-secondary'); ?>" href="<?php echo esc_url( admin_url( 'admin.php?page=' . sanitize_text_field( $_GET['page'] ) . '&tab=' . $this->this_tab ) ); ?>">
```

---

```
======================================
Round Summary

Target:          enquiry-quotation-for-woocommerce
Version:         2.2.34.46
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
