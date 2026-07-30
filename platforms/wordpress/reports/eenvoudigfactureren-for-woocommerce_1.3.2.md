# Vulnerability Scan Report — `eenvoudigfactureren-for-woocommerce` v1.3.2

- Generated: 2026-07-29 23:58:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f2fa8e3432c85d5b2c1a4f5756444998cef9c559e482a7da43b9a83c2c1f75b3`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 7 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### ⚪ XSS — `admin/general-settings.php:130` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/general-settings.php
+++ b/admin/general-settings.php
@@ -130 +130 @@
+                            // FIX: esc_html( $mail_document )   /* or esc_attr / wp_kses_post depending on context */
                             <label><input type="checkbox" value="1" name="wcef_mail_document" <?php if ($mail_document) echo 'checked'; ?>/> <?php _e('On creation automatically send to customer', 'eenvoudigfactureren-for-woocommerce' ); ?></label>
```

### ⚪ XSS — `admin/general-settings.php:137` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/general-settings.php
+++ b/admin/general-settings.php
@@ -137 +137 @@
+                            // FIX: esc_html( $mail_document_only_business_orders )   /* or esc_attr / wp_kses_post depending on context */
                             <label><input type="checkbox" value="1" name="wcef_mail_document_only_business_orders" <?php if ($mail_document_only_business_orders) echo 'checked'; ?>/> <?php _e('Only send to customer when order is for business customer', 'eenvoudigfactureren-for-woocommerce' ); ?></label>
```

### ⚪ XSS — `admin/general-settings.php:144` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/general-settings.php
+++ b/admin/general-settings.php
@@ -144 +144 @@
+                            // FIX: esc_html( $set_paid )   /* or esc_attr / wp_kses_post depending on context */
                             <label><input type="checkbox" value="1" name="wcef_set_paid" <?php if ($set_paid) echo 'checked'; ?>/> <?php _e('Mark invoice as paid when WooCommerce order is paid', 'eenvoudigfactureren-for-woocommerce' ); ?></label><br>
```

### ⚪ XSS — `admin/general-settings.php:152` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/general-settings.php
+++ b/admin/general-settings.php
@@ -152 +152 @@
+                            // FIX: esc_html( $set_paid_always )   /* or esc_attr / wp_kses_post depending on context */
                             <label><input type="checkbox" value="1" name="wcef_set_paid_always" <?php if ($set_paid_always) echo 'checked'; ?>/> <?php _e('Always mark invoice as paid', 'eenvoudigfactureren-for-woocommerce' ); ?></label><br>
```

### ⚪ XSS — `admin/general-settings.php:160` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/general-settings.php
+++ b/admin/general-settings.php
@@ -160 +160 @@
+                            // FIX: esc_html( $add_sku )   /* or esc_attr / wp_kses_post depending on context */
                             <label><input type="checkbox" value="1" name="wcef_add_sku" <?php if ($add_sku) echo 'checked'; ?>/> <?php _e('Add SKU (item code)', 'eenvoudigfactureren-for-woocommerce' ); ?></label>
```

### ⚪ XSS — `admin/general-settings.php:167` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/general-settings.php
+++ b/admin/general-settings.php
@@ -167 +167 @@
+                            // FIX: esc_html( $search_client_number )   /* or esc_attr / wp_kses_post depending on context */
                             <label><input type="checkbox" value="1" name="wcef_search_client_number" <?php if ($search_client_number) echo 'checked'; ?>/> <?php _e('Use client number to search for existing clients', 'eenvoudigfactureren-for-woocommerce' ); ?></label>
```

### ⚪ XSS — `admin/general-settings.php:174` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/general-settings.php
+++ b/admin/general-settings.php
@@ -174 +174 @@
+                            // FIX: esc_html( $use_order_reference )   /* or esc_attr / wp_kses_post depending on context */
                             <label><input type="checkbox" value="1" name="wcef_use_order_reference" <?php if ($use_order_reference) echo 'checked'; ?>/> <?php _e('Use WooCommerce order number as reference on the document', 'eenvoudigfactureren-for-woocommerce' ); ?></label>
```

## Cross-verified false positives

### ⚫ XSS — `admin/api-settings.php:136` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/api-settings.php
+++ b/admin/api-settings.php
@@ -136 +136 @@
+            // FIX: esc_html( $_GET['page'] )   /* or esc_attr / wp_kses_post depending on context */
             <input type="hidden" name="_wcef_page" value="<?php echo esc_attr( isset($_GET['page']) ? $_GET['page'] : 'wc-eenvoudigfactureren-settings-page' ); ?>">
```

---

```
======================================
Round Summary

Target:          eenvoudigfactureren-for-woocommerce
Version:         1.3.2
Finding:         xss via echo
Status:          needs_review
Candidates:      7  FalsePositives(x-verified): 1
Root Cause:      <label><input type="checkbox" value="1" name="wcef_mail_document" <?php if ($mai
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
