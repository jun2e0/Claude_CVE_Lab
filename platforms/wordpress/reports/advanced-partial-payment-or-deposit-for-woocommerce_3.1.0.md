# Vulnerability Scan Report — `advanced-partial-payment-or-deposit-for-woocommerce` v3.1.0

- Generated: 2026-08-25 04:09:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `656b4ffcaf5004da1fe4cb577d9c62ee73bd8b4eb754e5c25d28d427995f9166`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 14 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/admin/class-mepp-admin-settings.php:177` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-mepp-admin-settings.php
+++ b/inc/admin/class-mepp-admin-settings.php
@@ -177 +177 @@
+                    // FIX: esc_html( $url )   /* or esc_attr / wp_kses_post depending on context */
                     <a href="<?php echo $url; ?>" class="mepp nav-tab <?php echo $active ? 'mepp-nav-tab-active' : ''; ?>" data-target="<?php echo $key; ?>"><?php echo $tab_name; ?></a>
```

### ⚪ XSS — `inc/admin/class-mepp-admin-product.php:129` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-mepp-admin-product.php
+++ b/inc/admin/class-mepp-admin-product.php
@@ -129 +129 @@
+            // FIX: esc_html( $inherit )   /* or esc_attr / wp_kses_post depending on context */
             <div class="<?php echo $inherit ? 'hidden' : ''; ?>  mepp_deposit_values options_group">
```

### ⚪ XSS — `inc/admin/class-mepp-admin-taxonomies.php:147` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-mepp-admin-taxonomies.php
+++ b/inc/admin/class-mepp-admin-taxonomies.php
@@ -147 +147 @@
+        // FIX: esc_html( $payment_details )   /* or esc_attr / wp_kses_post depending on context */
         <table class="widefat striped" data-populate='<?php echo $payment_details; ?>' id="payment_plan_details">
```

### ⚪ XSS — `inc/admin/class-mepp-admin-taxonomies.php:166` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/admin/class-mepp-admin-taxonomies.php
+++ b/inc/admin/class-mepp-admin-taxonomies.php
@@ -166 +166 @@
+                           // FIX: esc_html( $deposit_percentage )   /* or esc_attr / wp_kses_post depending on context */
                            value="<?php echo $deposit_percentage; ?>"/>
```

### ⚪ XSS — `inc/class-mepp-add-to-cart.php:186` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-mepp-add-to-cart.php
+++ b/inc/class-mepp-add-to-cart.php
@@ -186 +186 @@
+                        // FIX: esc_html( $product_id )   /* or esc_attr / wp_kses_post depending on context */
                         product_id: <?php echo $product_id; ?> ,
```

### ⚪ XSS — `inc/class-mepp-add-to-cart.php:224` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-mepp-add-to-cart.php
+++ b/inc/class-mepp-add-to-cart.php
@@ -224 +224 @@
+                    // FIX: esc_html( $product_id )   /* or esc_attr / wp_kses_post depending on context */
                     product_id: <?php echo $product_id; ?> ,
```

### ⚪ XSS — `inc/class-mepp-add-to-cart.php:242` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-mepp-add-to-cart.php
+++ b/inc/class-mepp-add-to-cart.php
@@ -242 +242 @@
+        // FIX: esc_html( $product_id )   /* or esc_attr / wp_kses_post depending on context */
         <div  data-product_id="<?php echo $product_id; ?>" style="height:20px; width:100%;"  data-ajax-refresh="<?php echo $ajax_refresh; ?>" class='magepeople_mepp_single_deposit_form'></div>
```

### ⚪ XSS — `inc/class-mepp-add-to-cart.php:844` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/inc/class-mepp-add-to-cart.php
+++ b/inc/class-mepp-add-to-cart.php
@@ -844 +844 @@
+        // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
         echo $this->get_deposit_container($product_id);
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/compatibility/mepp-ppcp-compatibility.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ppc-create-order`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax modify_cart_data() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:63` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:72` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:84` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:85` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_deposit_amount)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:86` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_deposit_amount_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:89` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:90` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_deposit_amount_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:216` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:227` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:239` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:240` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_deposit_amount)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:241` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_deposit_amount_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:244` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_enabled)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `inc/admin/views/order-recalculate-deposit-modal.php:245` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped STORED value rendered site-wide (reach=ADMIN,FRONTEND, key=mepp_checkout_mode_deposit_amount_type)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `inc/compatibility/mepp-ppcp-compatibility.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/inc/compatibility/mepp-ppcp-compatibility.php
+++ b/inc/compatibility/mepp-ppcp-compatibility.php
@@ -44 +44 @@
+        // FIX: use an allowlist; validate_file($stream) and restrict to a known base dir
         $stream = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          advanced-partial-payment-or-deposit-for-woocommerce
Version:         3.1.0
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      23  FalsePositives(x-verified): 1
Root Cause:      <a href="<?php echo $url; ?>" class="mepp nav-tab <?php echo $active ? 'mepp-nav
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
