# Vulnerability Scan Report — `wc-exporter-for-danea` v1.6.6

- Generated: 2026-09-12 09:14:16Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7392c23d7159e518c1c52c737690dfb8f5d3b586e38b169cc8eb6d2c91b4d5c4`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 11 |
| ⚪ needs_review | 24 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:13` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -13 +13 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wcexd_company_invoice', $wcexd_company_invoice );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:14` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -14 +14 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'billing_wcexd_piva_active', $wcexd_company_invoice );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:20` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -20 +20 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wcexd_private_invoice', $wcexd_private_invoice );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:26` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -26 +26 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wcexd_private', $wcexd_private );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:41` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -41 +41 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wcexd_document_type', $wcexd_document_type );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:47` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -47 +47 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wcexd_cf_mandatory', $wcexd_cf_mandatory );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:53` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -53 +53 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wcexd_fields_check', $wcexd_fields_check );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:59` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -59 +59 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wcexd_vies_check', $wcexd_vies_check );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:65` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -65 +65 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'billing_wcexd_pec_active', $wcexd_pec_active );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:71` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -71 +71 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'billing_wcexd_pa_code_active', $wcexd_pa_code_active );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:77` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -77 +77 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wcexd_piva_only_ue', $wcexd_piva_only_ue );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:83` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -83 +83 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wcexd_only_italy', $wcexd_only_italy );
```

### ⚪ OPTIONS_WRITE — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:89` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -89 +89 @@
+    // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
     update_option( 'wcexd_cf_only_italy', $wcexd_cf_only_italy );
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:105` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -105 +105 @@
+                            // FIX: esc_html( $wcexd_company_invoice )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="checkbox" name="wcexd_company_invoice" value="1"<?php echo $wcexd_company_invoice == 1 ? ' checked="checked"' : ''; ?>>
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:111` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -111 +111 @@
+                            // FIX: esc_html( $wcexd_private_invoice )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="checkbox" name="wcexd_private_invoice" value="1"<?php echo $wcexd_private_invoice == 1 ? ' checked="checked"' : ''; ?>>
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:117` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -117 +117 @@
+                            // FIX: esc_html( $wcexd_private )   /* or esc_attr / wp_kses_post depending on context */
                             <input type="checkbox" name="wcexd_private" value="1"<?php echo $wcexd_private == 1 ? ' checked="checked"' : ''; ?>>
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -128 +128 @@
+                        // FIX: esc_html( $wcexd_document_type )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="wcexd_document_type" value="1"<?php echo $wcexd_document_type == 1 ? ' checked="checked"' : ''; ?>>
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:151` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -151 +151 @@
+                        // FIX: esc_html( $wcexd_fields_check )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="wcexd_fields_check" value="1"<?php echo $wcexd_fields_check == 1 ? ' checked="checked"' : ''; ?>>
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:160` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -160 +160 @@
+                        // FIX: esc_html( $wcexd_vies_check )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="wcexd_vies_check" value="1"<?php echo $wcexd_vies_check == 1 ? ' checked="checked"' : ''; ?>>
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:169` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -169 +169 @@
+                        // FIX: esc_html( $wcexd_pec_active )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="wcexd_pec_active" value="1"<?php echo $wcexd_pec_active == 1 ? ' checked="checked"' : ''; ?>>
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:178` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -178 +178 @@
+                        // FIX: esc_html( $wcexd_pa_code_active )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="wcexd_pa_code_active" value="1"<?php echo $wcexd_pa_code_active == 1 ? ' checked="checked"' : ''; ?>>
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:187` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -187 +187 @@
+                        // FIX: esc_html( $wcexd_piva_only_ue )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="wcexd_piva_only_ue" value="1"<?php echo $wcexd_piva_only_ue == 1 ? ' checked="checked"' : ''; ?>>
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:196` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -196 +196 @@
+                        // FIX: esc_html( $wcexd_only_italy )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="wcexd_only_italy" value="1"<?php echo $wcexd_only_italy == 1 ? ' checked="checked"' : ''; ?>>
```

### ⚪ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:205` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -205 +205 @@
+                        // FIX: esc_html( $wcexd_cf_only_italy )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="checkbox" name="wcexd_cf_only_italy" value="1"<?php echo $wcexd_cf_only_italy == 1 ? ' checked="checked"' : ''; ?>>
```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:105` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=wcexd_company_invoice)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:111` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=wcexd_private_invoice)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:117` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=wcexd_private)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:128` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=wcexd_document_type)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:151` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=wcexd_fields_check)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:160` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=wcexd_vies_check)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:169` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=billing_wcexd_pec_active)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:178` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=billing_wcexd_pa_code_active)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:187` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=wcexd_piva_only_ue)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:196` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=wcexd_only_italy)

**Suggested fix (diff):**

```diff

```

### 🔶 XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:205` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=wcexd_cf_only_italy)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:138` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -138 +138 @@
+                            // FIX: esc_html( $wcexd_cf_mandatory )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="0"<?php echo 0 == $wcexd_cf_mandatory ? ' selected="selected"' : null;  ?>><?php esc_html_e( 'Never', 'wc-exporter-for-danea' ); ?></option>
```

### ⚫ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -139 +139 @@
+                            // FIX: esc_html( $wcexd_cf_mandatory )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="1"<?php echo 1 == $wcexd_cf_mandatory ? ' selected="selected"' : null;  ?>><?php esc_html_e( 'Only with receipts', 'wc-exporter-for-danea' ); ?></option>
```

### ⚫ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:140` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -140 +140 @@
+                            // FIX: esc_html( $wcexd_cf_mandatory )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="2"<?php echo 2 == $wcexd_cf_mandatory ? ' selected="selected"' : null;  ?>><?php esc_html_e( 'Only with invoices', 'wc-exporter-for-danea' ); ?></option>
```

### ⚫ XSS — `includes/wc-checkout-fields/templates/wcexd-checkout-template.php:141` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
+++ b/includes/wc-checkout-fields/templates/wcexd-checkout-template.php
@@ -141 +141 @@
+                            // FIX: esc_html( $wcexd_cf_mandatory )   /* or esc_attr / wp_kses_post depending on context */
                             <option value="3"<?php echo 3 == $wcexd_cf_mandatory ? ' selected="selected"' : null;  ?>><?php esc_html_e( 'Always', 'wc-exporter-for-danea' ); ?></option>
```

---

```
======================================
Round Summary

Target:          wc-exporter-for-danea
Version:         1.6.6
Finding:         options_write via update_option
Status:          needs_review
Candidates:      35  FalsePositives(x-verified): 4
Root Cause:      update_option( 'wcexd_company_invoice', $wcexd_company_invoice );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
